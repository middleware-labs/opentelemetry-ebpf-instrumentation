// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	logdata "go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/buildinfo"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const (
	flowScopeName = "obi.flow"

	flowEventConnection = "obi.flow.connection"
	flowEventDNS        = "obi.flow.dns"

	// flowRecordsPerExport bounds the size of each logs batch handed to the consumer
	flowRecordsPerExport = 1000
)

// StatFlowLogsConfig configures the export of the stats as flow log records: one record per
// connection (or DNS lookup kind) and interval, with all its counters as attributes
type StatFlowLogsConfig struct {
	Logs        *otelcfg.LogsConfig
	Interval    time.Duration
	MaxRecords  int
	CommonCfg   *perapp.GlobalMetricsConfig
	SelectorCfg *attributes.SelectorConfig
}

func (c *StatFlowLogsConfig) Enabled() bool {
	return c.Logs != nil && (c.Logs.LogsExport != nil || c.Logs.Protocol == otelcfg.ProtocolDebug) &&
		c.CommonCfg.Features.StatMetrics()
}

func fllog() *slog.Logger {
	return slog.With("component", "otel.StatFlowLogsExporter")
}

// flowCounter is a counter attribute of a flow record
type flowCounter uint8

const (
	flowBytesTransmit flowCounter = iota
	flowBytesReceive
	flowPacketsTransmit
	flowPacketsReceive
	flowTCPIoTransmit
	flowTCPIoReceive
	flowTCPSuccessful
	flowTCPClosed
	flowTCPFailedUnknown
	flowTCPFailedRefused
	flowTCPFailedReset
	flowTCPFailedTimedOut
	flowTCPFailedHostUnreachable
	flowTCPFailedNetUnreachable
	flowTCPFailedOther
	flowTCPRetransmitsOther
	flowTCPRetransmitsFast
	flowTCPRetransmitsTimeout
	flowTCPZeroWindow
	flowTCPFlowControlUnknown
	flowTCPCongestionRTO
	flowTCPCongestionRecovery
	flowTCPCongestionUnknown
	flowTCPECNCEPackets
	flowTCPReorderingEvents
	flowTCPOutOfOrderPackets
	flowTCPResetsTransmit
	flowTCPResetsReceive
	flowCounters
)

var flowCounterNames = [flowCounters]string{
	flowBytesTransmit:            "obi.flow.bytes.transmit",
	flowBytesReceive:             "obi.flow.bytes.receive",
	flowPacketsTransmit:          "obi.flow.packets.transmit",
	flowPacketsReceive:           "obi.flow.packets.receive",
	flowTCPIoTransmit:            "obi.flow.tcp.io.transmit",
	flowTCPIoReceive:             "obi.flow.tcp.io.receive",
	flowTCPSuccessful:            "obi.flow.tcp.connections.successful",
	flowTCPClosed:                "obi.flow.tcp.connections.closed",
	flowTCPFailedUnknown:         "obi.flow.tcp.connections.failed.unknown",
	flowTCPFailedRefused:         "obi.flow.tcp.connections.failed.refused",
	flowTCPFailedReset:           "obi.flow.tcp.connections.failed.reset",
	flowTCPFailedTimedOut:        "obi.flow.tcp.connections.failed.timed_out",
	flowTCPFailedHostUnreachable: "obi.flow.tcp.connections.failed.host_unreachable",
	flowTCPFailedNetUnreachable:  "obi.flow.tcp.connections.failed.net_unreachable",
	flowTCPFailedOther:           "obi.flow.tcp.connections.failed.other",
	flowTCPRetransmitsOther:      "obi.flow.tcp.retransmits.other",
	flowTCPRetransmitsFast:       "obi.flow.tcp.retransmits.fast",
	flowTCPRetransmitsTimeout:    "obi.flow.tcp.retransmits.timeout",
	flowTCPZeroWindow:            "obi.flow.tcp.flow_control.zero_window",
	flowTCPFlowControlUnknown:    "obi.flow.tcp.flow_control.unknown",
	flowTCPCongestionRTO:         "obi.flow.tcp.congestion.rto",
	flowTCPCongestionRecovery:    "obi.flow.tcp.congestion.recovery",
	flowTCPCongestionUnknown:     "obi.flow.tcp.congestion.unknown",
	flowTCPECNCEPackets:          "obi.flow.tcp.ecn_ce_packets",
	flowTCPReorderingEvents:      "obi.flow.tcp.reordering_events",
	flowTCPOutOfOrderPackets:     "obi.flow.tcp.out_of_order_packets",
	flowTCPResetsTransmit:        "obi.flow.tcp.resets.transmit",
	flowTCPResetsReceive:         "obi.flow.tcp.resets.receive",
}

// flowSample is a min / max / sum / count of the measures of a flow, like the TCP RTTs
type flowSample struct {
	count, sum uint64
	min, max   uint64
}

func (s *flowSample) add(v uint64) {
	if s.count == 0 || v < s.min {
		s.min = v
	}
	s.max = max(s.max, v)
	s.sum += v
	s.count++
}

func (s *flowSample) put(m pcommon.Map, prefix string) {
	if s.count == 0 {
		return
	}
	m.PutInt(prefix+".count", int64(s.count))
	m.PutInt(prefix+".sum", int64(s.sum))
	m.PutInt(prefix+".min", int64(s.min))
	m.PutInt(prefix+".max", int64(s.max))
}

type flowKey struct {
	dns   bool
	attrs attribute.Distinct
}

// flowRecord is a connection, or a DNS lookup kind, during the interval
type flowRecord struct {
	attrs    attribute.Set
	counters [flowCounters]uint64
	rttUs    flowSample
	dnsNs    flowSample
}

type statFlowLogsExporter struct {
	log        *slog.Logger
	metrics    imetrics.Reporter
	send       otelcfg.LogsExportFunc
	interval   time.Duration
	maxRecords int
	resource   []attribute.KeyValue
	connAttrs  []attributes.Field[*ebpf.Stat, attribute.KeyValue]
	dnsAttrs   []attributes.Field[*ebpf.Stat, attribute.KeyValue]
	in         <-chan []*ebpf.Stat

	// flows of the current interval: a new map for each interval, so the memory of a busy one
	// is released
	flows     map[flowKey]*flowRecord
	lastFlush time.Time
	kvs       []attribute.KeyValue
	// dropped are the records of the current interval not added because it had maxRecords
	dropped int
}

func StatFlowLogsExporterProvider(
	ctxInfo *global.ContextInfo,
	cfg *StatFlowLogsConfig,
	input *msg.Queue[[]*ebpf.Stat],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled() {
			return swarm.EmptyRunFunc()
		}
		if cfg.SelectorCfg.SelectionCfg == nil {
			cfg.SelectorCfg.SelectionCfg = make(attributes.Selection)
		}
		exporter, err := newStatFlowLogsExporter(ctxInfo, cfg, input)
		if err != nil {
			return nil, err
		}
		return exporter.Do, nil
	}
}

func newStatFlowLogsExporter(
	ctxInfo *global.ContextInfo,
	cfg *StatFlowLogsConfig,
	input *msg.Queue[[]*ebpf.Stat],
) (*statFlowLogsExporter, error) {
	attrProv, err := attributes.NewAttrSelector(ctxInfo.MetricAttributeGroups, cfg.SelectorCfg)
	if err != nil {
		return nil, fmt.Errorf("stats flow logs exporter attributes: %w", err)
	}
	send := cfg.Logs.LogsExport
	if send == nil {
		send = writeLogsJSON
	}
	// a connection flow has the attributes of obi.stat.bytes but the direction, which becomes
	// the transmit and receive counters
	connNames := slices.DeleteFunc(slices.Clone(attrProv.For(attributes.StatSocketBytes)),
		func(n attr.Name) bool { return n == attr.NetworkIoDirection })
	return &statFlowLogsExporter{
		log:        fllog(),
		metrics:    ctxInfo.Metrics,
		send:       send,
		interval:   cfg.Interval,
		maxRecords: cfg.MaxRecords,
		resource:   getFilteredStatsResourceAttrs(ctxInfo.NodeMeta.HostID, cfg.SelectorCfg.SelectionCfg),
		connAttrs:  flowGetters(ebpf.FlowGetters, connNames),
		dnsAttrs:   flowGetters(ebpf.StatGetters, attrProv.For(attributes.StatDNSLookupDuration)),
		in:         input.Subscribe(msg.SubscriberName("otel.StatFlowLogsExporter")),
		flows:      map[flowKey]*flowRecord{},
		lastFlush:  time.Now(),
	}, nil
}

// flowGetters returns the getters of the flow attributes, omitting the empty ones like the
// stat metrics do
func flowGetters(
	getters attributes.NamedGetters[*ebpf.Stat, attribute.KeyValue], names []attr.Name,
) []attributes.Field[*ebpf.Stat, attribute.KeyValue] {
	fields := attributes.OpenTelemetryGetters(getters, names)
	for i := range fields {
		get := fields[i].Get
		fields[i].Get = func(s *ebpf.Stat) attribute.KeyValue {
			kv := get(s)
			if kv.Value.Type() == attribute.STRING && kv.Value.AsString() == "" {
				return attribute.KeyValue{}
			}
			return kv
		}
	}
	return fields
}

func (e *statFlowLogsExporter) Do(ctx context.Context) {
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case stats, ok := <-e.in:
			if !ok {
				e.flush(ctx)
				return
			}
			for _, s := range stats {
				e.add(s)
			}
		case <-ticker.C:
			e.flush(ctx)
		case <-ctx.Done():
			return
		}
	}
}

func (e *statFlowLogsExporter) add(s *ebpf.Stat) {
	dns := s.DNSLookup != nil
	getters := e.connAttrs
	if dns {
		getters = e.dnsAttrs
	}
	e.kvs = e.kvs[:0]
	for i := range getters {
		if kv := getters[i].Get(s); kv.Valid() {
			e.kvs = append(e.kvs, kv)
		}
	}
	set := attribute.NewSet(e.kvs...)
	key := flowKey{dns: dns, attrs: set.Equivalent()}
	f, ok := e.flows[key]
	if !ok {
		if len(e.flows) >= e.maxRecords {
			e.dropped++
			return
		}
		f = &flowRecord{attrs: set}
		e.flows[key] = f
	}
	f.addStat(s)
}

// addStat adds the values of a stat to its flow, like the stat metrics exporter records them
func (f *flowRecord) addStat(s *ebpf.Stat) {
	c := &f.counters
	if t := s.SocketTraffic; t != nil {
		if ebpf.NetworkIoDirectionCode(t.Direction) == ebpf.CodeDirectionTransmit {
			c[flowBytesTransmit] += t.Bytes
			c[flowPacketsTransmit] += t.Packets
		} else {
			c[flowBytesReceive] += t.Bytes
			c[flowPacketsReceive] += t.Packets
		}
	}
	if io := s.TCPIo; io != nil {
		if ebpf.NetworkIoDirectionCode(io.Direction) == ebpf.CodeDirectionTransmit {
			c[flowTCPIoTransmit] += io.Bytes
		} else {
			c[flowTCPIoReceive] += io.Bytes
		}
	}
	if rtt := s.TCPRtt; rtt != nil {
		f.rttUs.add(uint64(rtt.SrttUs))
		for _, us := range rtt.Merged {
			f.rttUs.add(uint64(us))
		}
	}
	if s.TCPSuccessfulConnection != nil {
		c[flowTCPSuccessful] += s.Events()
	}
	if s.TCPClosedConnection != nil {
		c[flowTCPClosed] += s.Events()
	}
	if failed := s.TCPFailedConnection; failed != nil {
		c[failedCounter(failed.Reason)] += s.Events()
	}
	if s.TCPRetransmit {
		c[retransmitCounter(s.TCPRetransmitType)] += s.Events()
	}
	if fc := s.TCPFlowControl; fc != nil {
		if ebpf.NetworkTCPFlowControlEventCode(fc.Event) == ebpf.CodeFlowControlEventZeroWindow {
			c[flowTCPZeroWindow] += s.Events()
		} else {
			c[flowTCPFlowControlUnknown] += s.Events()
		}
	}
	if cg := s.TCPCongestion; cg != nil {
		c[flowTCPECNCEPackets] += uint64(cg.DeliveredCE)
		c[flowTCPReorderingEvents] += uint64(cg.ReordSeen)
		c[flowTCPOutOfOrderPackets] += uint64(cg.RcvOOOPack)
	}
	if ev := s.TCPCongestionEvent; ev != nil {
		c[congestionCounter(ev.Event)] += s.Events()
	}
	if rst := s.TCPReset; rst != nil {
		if ebpf.NetworkIoDirectionCode(rst.Direction) == ebpf.CodeDirectionTransmit {
			c[flowTCPResetsTransmit]++
		} else {
			c[flowTCPResetsReceive]++
		}
	}
	if dns := s.DNSLookup; dns != nil {
		f.dnsNs.add(uint64(dns.Duration.Nanoseconds()))
		for _, d := range dns.Merged {
			f.dnsNs.add(uint64(d.Nanoseconds()))
		}
	}
}

func failedCounter(reason uint8) flowCounter {
	switch ebpf.TCPFailReasonTypeCode(reason) {
	case ebpf.CodeConnectionRefused:
		return flowTCPFailedRefused
	case ebpf.CodeConnectionReset:
		return flowTCPFailedReset
	case ebpf.CodeTimedOut:
		return flowTCPFailedTimedOut
	case ebpf.CodeHostUnreachable:
		return flowTCPFailedHostUnreachable
	case ebpf.CodeNetUnreachable:
		return flowTCPFailedNetUnreachable
	case ebpf.CodeOther:
		return flowTCPFailedOther
	default:
		return flowTCPFailedUnknown
	}
}

func retransmitCounter(t uint8) flowCounter {
	switch ebpf.NetworkTCPRetransmitTypeCode(t) {
	case ebpf.CodeRetransmitFast:
		return flowTCPRetransmitsFast
	case ebpf.CodeRetransmitTimeout:
		return flowTCPRetransmitsTimeout
	default:
		return flowTCPRetransmitsOther
	}
}

func congestionCounter(event uint8) flowCounter {
	switch ebpf.NetworkTCPCongestionEventCode(event) {
	case ebpf.CodeCongestionEventRTO:
		return flowTCPCongestionRTO
	case ebpf.CodeCongestionEventRecovery:
		return flowTCPCongestionRecovery
	default:
		return flowTCPCongestionUnknown
	}
}

// flush sends the flows of the interval, in batches of flowRecordsPerExport records, and
// starts a new interval
func (e *statFlowLogsExporter) flush(ctx context.Context) {
	now := time.Now()
	interval := now.Sub(e.lastFlush)
	e.lastFlush = now
	if e.dropped > 0 {
		e.log.Warn("too many flows in the interval: the stats of the new ones are dropped."+
			" Increase stats.flow_logs_max_records, or check that the attribute selection excludes the client ports",
			"maxRecords", e.maxRecords, "droppedStats", e.dropped)
		e.metrics.StatsFlowLogsDropped(e.dropped)
		e.dropped = 0
	}
	if len(e.flows) == 0 {
		return
	}
	flows := e.flows
	e.flows = make(map[flowKey]*flowRecord, len(flows))

	var logs logdata.Logs
	var records logdata.LogRecordSlice
	pending := 0
	for key, f := range flows {
		if pending == 0 {
			logs, records = e.newLogs()
		}
		f.appendTo(records.AppendEmpty(), key.dns, now, interval)
		pending++
		if pending == flowRecordsPerExport {
			e.export(ctx, logs)
			pending = 0
		}
	}
	if pending > 0 {
		e.export(ctx, logs)
	}
}

func (e *statFlowLogsExporter) newLogs() (logdata.Logs, logdata.LogRecordSlice) {
	logs := logdata.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	addKeyValues(rl.Resource().Attributes(), e.resource)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName(flowScopeName)
	sl.Scope().SetVersion(buildinfo.Version)
	records := sl.LogRecords()
	records.EnsureCapacity(flowRecordsPerExport)
	return logs, records
}

func (e *statFlowLogsExporter) export(ctx context.Context, logs logdata.Logs) {
	if err := e.send(ctx, logs); err != nil {
		e.log.Debug("can't export flow logs", "records", logs.LogRecordCount(), "error", err)
	}
}

func (f *flowRecord) appendTo(lr logdata.LogRecord, dns bool, now time.Time, interval time.Duration) {
	ts := pcommon.NewTimestampFromTime(now)
	lr.SetTimestamp(ts)
	lr.SetObservedTimestamp(ts)
	event := flowEventConnection
	if dns {
		event = flowEventDNS
	}
	lr.SetEventName(event)

	m := lr.Attributes()
	m.EnsureCapacity(f.attrs.Len() + len(f.counters) + 1)
	for it := f.attrs.Iter(); it.Next(); {
		addKeyValue(m, it.Attribute())
	}
	m.PutInt("obi.flow.interval_ms", interval.Milliseconds())
	for i, v := range f.counters {
		if v != 0 {
			m.PutInt(flowCounterNames[i], int64(v))
		}
	}
	f.rttUs.put(m, "obi.flow.tcp.rtt_us")
	f.dnsNs.put(m, "obi.flow.dns.duration_ns")
}

func addKeyValues(m pcommon.Map, kvs []attribute.KeyValue) {
	m.EnsureCapacity(m.Len() + len(kvs))
	for _, kv := range kvs {
		addKeyValue(m, kv)
	}
}

func addKeyValue(m pcommon.Map, kv attribute.KeyValue) {
	key := string(kv.Key)
	switch kv.Value.Type() {
	case attribute.STRING:
		m.PutStr(key, kv.Value.AsString())
	case attribute.INT64:
		m.PutInt(key, kv.Value.AsInt64())
	case attribute.BOOL:
		m.PutBool(key, kv.Value.AsBool())
	case attribute.FLOAT64:
		m.PutDouble(key, kv.Value.AsFloat64())
	default:
		m.PutStr(key, kv.Value.Emit())
	}
}
