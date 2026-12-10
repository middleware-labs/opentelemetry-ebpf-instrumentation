// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	logdata "go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/otel/attribute"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
)

func testFlowExporter(t *testing.T) (*statFlowLogsExporter, *[]logdata.Logs) {
	t.Helper()
	var sent []logdata.Logs
	names := []attr.Name{attr.SrcAddress, attr.DstAddress, attr.ServerPort, attr.NetworkConnectionRole, attr.NetworkTransport}
	return &statFlowLogsExporter{
		log:        fllog(),
		metrics:    imetrics.NoopReporter{},
		maxRecords: 1 << 20,
		send: func(_ context.Context, l logdata.Logs) error {
			sent = append(sent, l)
			return nil
		},
		resource:  []attribute.KeyValue{attribute.String("host.id", "h1")},
		connAttrs: flowGetters(ebpf.FlowGetters, names),
		dnsAttrs:  flowGetters(ebpf.StatGetters, []attr.Name{attr.SrcAddress, attr.DNSQuestionName}),
		flows:     map[flowKey]*flowRecord{},
		lastFlush: time.Now(),
	}, &sent
}

func addr(ip string) pipe.IPAddr {
	return pipe.IPAddr(net.ParseIP(ip).To16())
}

func conn(server uint16) pipe.CommonAttrs {
	return pipe.CommonAttrs{SrcAddr: addr("10.0.0.1"), DstAddr: addr("10.0.0.2"), SrcPort: 40000, DstPort: server}
}

func TestFlowLogsMergeTheStatsOfAConnection(t *testing.T) {
	e, sent := testFlowExporter(t)
	client := uint8(ebpf.CodeRoleClient)
	stats := []*ebpf.Stat{
		{Type: ebpf.StatTypeSocketTraffic, ServerPort: 443, CommonAttrs: conn(443), SocketTraffic: &ebpf.SocketTraffic{
			Transport: syscall.IPPROTO_TCP, Direction: uint8(ebpf.CodeDirectionTransmit), Role: client, Bytes: 100, Packets: 2,
		}},
		{Type: ebpf.StatTypeSocketTraffic, ServerPort: 443, CommonAttrs: conn(443), SocketTraffic: &ebpf.SocketTraffic{
			Transport: syscall.IPPROTO_TCP, Direction: uint8(ebpf.CodeDirectionReceive), Role: client, Bytes: 1000, Packets: 3,
		}},
		// a second connection to the same server, merged by the rollup
		{Type: ebpf.StatTypeSocketTraffic, ServerPort: 443, CommonAttrs: conn(443), SocketTraffic: &ebpf.SocketTraffic{
			Transport: syscall.IPPROTO_TCP, Direction: uint8(ebpf.CodeDirectionTransmit), Role: client, Bytes: 50, Packets: 1,
		}},
		{Type: ebpf.StatTypeTCPRtt, ServerPort: 443, CommonAttrs: conn(443),
			TCPRtt: &ebpf.TCPRtt{SrttUs: 300, Role: client, Merged: []uint32{100}}},
		{Type: ebpf.StatTypeTCPSuccessfulConnection, ServerPort: 443, CommonAttrs: conn(443), Count: 2,
			TCPSuccessfulConnection: &ebpf.TCPSuccessfulConnection{Role: client}},
		{Type: ebpf.StatTypeTCPRetransmit, ServerPort: 443, CommonAttrs: conn(443), TCPRetransmit: true,
			TCPRetransmitType: uint8(ebpf.CodeRetransmitTimeout), TCPRetransmitRole: client},
		{Type: ebpf.StatTypeTCPFailedConnection, ServerPort: 443, CommonAttrs: conn(443),
			TCPFailedConnection: &ebpf.TCPFailedConnection{Reason: uint8(ebpf.CodeConnectionRefused), Role: client}},
		// another server: its own flow
		{Type: ebpf.StatTypeSocketTraffic, ServerPort: 80, CommonAttrs: conn(80), SocketTraffic: &ebpf.SocketTraffic{
			Transport: syscall.IPPROTO_TCP, Direction: uint8(ebpf.CodeDirectionTransmit), Role: client, Bytes: 7, Packets: 1,
		}},
		{Type: ebpf.StatTypeDNSLookup, CommonAttrs: conn(53),
			DNSLookup: &ebpf.DNSLookup{QName: "example.com", Duration: 2 * time.Millisecond, Merged: []time.Duration{4 * time.Millisecond}}},
	}
	for _, s := range stats {
		e.add(s)
	}
	e.flush(t.Context())

	require.Len(t, *sent, 1)
	logs := (*sent)[0]
	require.Equal(t, 3, logs.LogRecordCount())
	res := logs.ResourceLogs().At(0)
	host, _ := res.Resource().Attributes().Get("host.id")
	assert.Equal(t, "h1", host.Str())

	records := map[string]map[string]any{}
	rs := res.ScopeLogs().At(0).LogRecords()
	for i := 0; i < rs.Len(); i++ {
		m := rs.At(i).Attributes().AsRaw()
		key := rs.At(i).EventName()
		if p, ok := m["server.port"]; ok {
			key += fmt.Sprintf("/%d", p)
		}
		records[key] = m
	}

	https := records["obi.flow.connection/443"]
	require.NotNil(t, https, "records: %v", records)
	assert.Equal(t, "client", https["network.connection.role"])
	assert.Equal(t, "tcp", https["network.transport"])
	assert.EqualValues(t, 150, https["obi.flow.bytes.transmit"])
	assert.EqualValues(t, 1000, https["obi.flow.bytes.receive"])
	assert.EqualValues(t, 3, https["obi.flow.packets.transmit"])
	assert.EqualValues(t, 3, https["obi.flow.packets.receive"])
	assert.EqualValues(t, 2, https["obi.flow.tcp.rtt_us.count"])
	assert.EqualValues(t, 400, https["obi.flow.tcp.rtt_us.sum"])
	assert.EqualValues(t, 100, https["obi.flow.tcp.rtt_us.min"])
	assert.EqualValues(t, 300, https["obi.flow.tcp.rtt_us.max"])
	assert.EqualValues(t, 2, https["obi.flow.tcp.connections.successful"])
	assert.EqualValues(t, 1, https["obi.flow.tcp.retransmits.timeout"])
	assert.EqualValues(t, 1, https["obi.flow.tcp.connections.failed.refused"])
	assert.NotContains(t, https, "obi.flow.tcp.connections.closed", "zero counters are omitted")

	http := records["obi.flow.connection/80"]
	require.NotNil(t, http)
	assert.EqualValues(t, 7, http["obi.flow.bytes.transmit"])

	dns := records["obi.flow.dns"]
	require.NotNil(t, dns)
	assert.Equal(t, "example.com", dns["dns.question.name"])
	assert.EqualValues(t, 2, dns["obi.flow.dns.duration_ns.count"])
	assert.EqualValues(t, 6_000_000, dns["obi.flow.dns.duration_ns.sum"])

	// the next interval starts empty
	e.flush(t.Context())
	assert.Len(t, *sent, 1)
}

func TestFlowLogsBatches(t *testing.T) {
	e, sent := testFlowExporter(t)
	for port := range flowRecordsPerExport + 10 {
		e.add(&ebpf.Stat{Type: ebpf.StatTypeSocketTraffic, ServerPort: uint16(port + 1), CommonAttrs: conn(uint16(port + 1)),
			SocketTraffic: &ebpf.SocketTraffic{Transport: syscall.IPPROTO_UDP, Bytes: 1, Packets: 1}})
	}
	e.flush(t.Context())
	require.Len(t, *sent, 2)
	assert.Equal(t, flowRecordsPerExport, (*sent)[0].LogRecordCount())
	assert.Equal(t, 10, (*sent)[1].LogRecordCount())
}

type droppedReporter struct {
	imetrics.NoopReporter
	dropped int
}

func (r *droppedReporter) StatsFlowLogsDropped(stats int) { r.dropped += stats }

func TestFlowLogsCap(t *testing.T) {
	e, sent := testFlowExporter(t)
	reporter := &droppedReporter{}
	e.metrics, e.maxRecords = reporter, 2
	traffic := func(port uint16, bytes uint64) *ebpf.Stat {
		return &ebpf.Stat{Type: ebpf.StatTypeSocketTraffic, ServerPort: port, CommonAttrs: conn(port),
			SocketTraffic: &ebpf.SocketTraffic{Transport: syscall.IPPROTO_TCP, Bytes: bytes, Packets: 1}}
	}
	e.add(traffic(80, 10))
	e.add(traffic(443, 20))
	// a third flow is over the cap: dropped
	e.add(traffic(8080, 30))
	e.add(traffic(8080, 30))
	// the flows already in the interval keep adding up
	e.add(traffic(80, 5))
	e.flush(t.Context())

	require.Len(t, *sent, 1)
	assert.Equal(t, 2, (*sent)[0].LogRecordCount())
	assert.Equal(t, 2, reporter.dropped)
	byPort := map[int64]int64{}
	rs := (*sent)[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i := 0; i < rs.Len(); i++ {
		m := rs.At(i).Attributes().AsRaw()
		byPort[m["server.port"].(int64)] = m["obi.flow.bytes.receive"].(int64)
	}
	assert.Equal(t, map[int64]int64{80: 15, 443: 20}, byPort)

	// the next interval starts with room again
	e.add(traffic(8080, 30))
	e.flush(t.Context())
	require.Len(t, *sent, 2)
	assert.Equal(t, 1, (*sent)[1].LogRecordCount())
	assert.Equal(t, 2, reporter.dropped)
}
