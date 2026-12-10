// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/statsolly/agent"

import (
	"context"
	"slices"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/filter"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/decorate"
	"go.opentelemetry.io/obi/pkg/internal/pipe/geoip"
	"go.opentelemetry.io/obi/pkg/internal/pipe/rdns"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/dynamicpid"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/procattrs"
	"go.opentelemetry.io/obi/pkg/internal/procmeta"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/export"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/inbound"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/selection"
)

func statAttrs(s *ebpf.Stat) *pipe.CommonAttrs { return &s.CommonAttrs }

// statProcesses returns the local and remote processes of the stats, for the sides whose
// process or container attributes are selected
func statProcesses(src, dst bool) func(s *ebpf.Stat) (procmeta.Process, procmeta.Process) {
	return func(s *ebpf.Stat) (procmeta.Process, procmeta.Process) {
		var srcProc, dstProc procmeta.Process
		if t := s.SocketTraffic; t != nil {
			srcProc = procmeta.Process{Pid: t.Pid, ExecName: t.ExecName, CgroupID: t.CgroupID}
			dstProc = procmeta.Process{Pid: t.DstPid, ExecName: t.DstExecName, CgroupID: t.DstCgroupID}
		} else {
			o := &s.Owner
			srcProc = procmeta.Process{Pid: o.Pid, ExecName: o.ExecName, CgroupID: o.CgroupID}
			dstProc = procmeta.Process{Pid: o.DstPid, ExecName: o.DstExecName, CgroupID: o.DstCgroupID, ContainerID: o.DstContainerID}
		}
		if !src {
			srcProc = procmeta.Process{}
		}
		if !dst {
			dstProc = procmeta.Process{}
		}
		return srcProc, dstProc
	}
}

// mockable functions for testing
var newRingBufTracer = func(s *Stats, out *msg.Queue[[]*ebpf.Stat]) swarm.RunFunc {
	return s.rbTracer.TraceLoop(out)
}

var newDNSTracer = func(s *Stats, out *msg.Queue[[]*ebpf.Stat]) swarm.RunFunc {
	return s.dnsTracer.TraceLoop(out)
}

var newSocketTrafficReader = func(s *Stats, out *msg.Queue[[]*ebpf.Stat]) swarm.RunFunc {
	return s.socketTraffic.TraceLoop(out)
}

// buildPipeline defines the different nodes in the OBI's StatsO11y module,
// as well as how they are interconnected (in its Connect() method)
func (s *Stats) buildPipeline(ctx, readerCtx context.Context) (*swarm.Runner, error) {
	alog := alog()

	alog.Debug("creating stats processing graph")

	selectorCfg := &attributes.SelectorConfig{
		SelectionCfg:            s.cfg.Attributes.Select,
		UseV2Selection:          s.cfg.Attributes.UseV2Selection,
		ExtraGroupAttributesCfg: s.cfg.Attributes.ExtraGroupAttributes,
	}

	swi := &swarm.Instancer{}
	// Start nodes: those generating stats (reading them from eBPF). They stop with readerCtx, so
	// the rest of the pipeline can drain what they sent.
	// ebpfStats can have several senders (RingBufTracer, DNSTracer, SocketTrafficReader), so it must
	// only be closed after all of them have marked it closeable.
	dnsLookups := s.cfg.Metrics.Features.StatsDNSLookups()
	socketTraffic := s.cfg.Metrics.Features.StatsSocketTraffic() ||
		ebpf.TCPMetricsFromRows(&s.cfg.Metrics.Features, &s.cfg.Stats.SocketTraffic)
	senders := 1
	if dnsLookups {
		senders++
	}
	if socketTraffic {
		senders++
	}
	ebpfStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "ebpfStats", msg.ClosingAttempts(senders))
	readRingBuf := newRingBufTracer(s, ebpfStats)
	swi.Add(swarm.DirectInstance(func(_ context.Context) { readRingBuf(readerCtx) }), swarm.WithID("RingBufTracer"))
	if dnsLookups {
		s.findDNSServerContainers(ctx)
		readDNS := newDNSTracer(s, ebpfStats)
		swi.Add(swarm.DirectInstance(func(_ context.Context) { readDNS(readerCtx) }), swarm.WithID("DNSTracer"))
	}
	if socketTraffic {
		readSocketTraffic := newSocketTrafficReader(s, ebpfStats)
		swi.Add(swarm.DirectInstance(func(_ context.Context) { readSocketTraffic(readerCtx) }), swarm.WithID("SocketTrafficReader"))
	}

	// Middle nodes: transforming stats and passing them to the next stage in the pipeline.
	// Many of the nodes here are not mandatory. It's decision of each InstanceFunc to decide
	// whether the node needs to be instantiated or just bypass their input/output channels.
	procDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "procDecoratedStats")
	features := &s.cfg.Metrics.Features
	srcProc, dstProc := processAttrsSelected(s.cfg,
		slices.Concat(socketTrafficMetrics(features), tcpStatMetrics(features), dnsMetrics(features)))
	swi.Add(procattrs.DecoratorProvider(s.processResolver(srcProc || dstProc), statProcesses(srcProc, dstProc),
		func(s *ebpf.Stat, p *procmeta.Pair) { s.Processes = p },
		ebpfStats, procDecoratedStats), swarm.WithID("ProcessAttributesDecorator"))

	kubeDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "kubeDecoratedStats")
	swi.Add(k8s.MetadataDecoratorProvider(ctx, &s.cfg.Attributes.Kubernetes,
		&metadata.MetadataProvider{
			K8sInformer:   s.ctxInfo.K8sInformer,
			CloudMetadata: s.cfg.CloudMetadata,
		},
		statAttrs, procDecoratedStats, kubeDecoratedStats), swarm.WithID("K8sMetadataDecorator"))

	dnsDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "dnsDecoratedStats")
	swi.Add(rdns.ReverseDNSProvider(&s.cfg.Stats.ReverseDNS, statAttrs, s.ctxInfo.EBPFReverseDNS, kubeDecoratedStats, dnsDecoratedStats),
		swarm.WithID("ReverseDNS"))

	geoIPDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "geoIPDecoratedStats")
	swi.Add(geoip.GeoIPProvider(&s.cfg.Stats.GeoIP, statAttrs,
		dnsDecoratedStats, geoIPDecoratedStats), swarm.WithID("GeoIPDecorator"))

	cidrDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "cidrDecoratedStats")
	swi.Add(cidr.DecoratorProvider(s.cfg.Stats.CIDRs, statAttrs, geoIPDecoratedStats, cidrDecoratedStats),
		swarm.WithID("CIDRDecorator"))

	collapsedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "collapsedStats")
	swi.Add(inbound.CollapseProvider(s.cfg.Stats.CollapseInboundPublic, cidrDecoratedStats, collapsedStats),
		swarm.WithID("InboundPublicCollapser"))

	decoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "decoratedStats")
	swi.Add(decorate.Decorate(s.agentIP, statAttrs, collapsedStats, decoratedStats),
		swarm.WithID("StatsDecorator"))

	dynamicFilteredStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "dynamicFilteredStats")
	var dynamicSelector selection.PIDSelector
	if s.ctxInfo.DynamicSelector != nil {
		dynamicSelector = s.ctxInfo.DynamicSelector.StatsMetrics()
	}
	dynamicDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "dynamicDecoratedStats")
	swi.Add(dynamicpid.MetadataDecoratorProvider(s.ctxInfo.DynamicSelector, dynamicSelector,
		s.ctxInfo.K8sInformer, statAttrs, decoratedStats, dynamicDecoratedStats),
		swarm.WithID("DynamicPIDMetadataDecorator"))
	swi.Add(filter.ByDynamicPID("stats", dynamicSelector, s.ctxInfo.K8sInformer,
		statAttrs, dynamicDecoratedStats, dynamicFilteredStats),
		swarm.WithID("DynamicPIDFilter"))

	filteredStats := s.ctxInfo.OverrideStatsExportQueue
	if filteredStats == nil {
		filteredStats = msgh.QueueFromConfig[[]*ebpf.Stat](s.cfg, s.ctxInfo.Metrics, "filteredStats")
	}
	swi.Add(filter.ByAttribute(s.cfg.Filters.Stats, nil, selectorCfg.ExtraGroupAttributesCfg, ebpf.StatStringGetters, dynamicFilteredStats, filteredStats),
		swarm.WithID("AttributeFilter"))

	// Terminal nodes export the stats record information out of the pipeline: OTEL, Prom and printer.
	// Not all the nodes are mandatory here. Is the responsibility of each Provider function to decide
	// whether each node is going to be instantiated or just ignored.
	if s.cfg.Stats.Export.Metrics() {
		swi.Add(otel.StatMetricsExporterProvider(s.ctxInfo, &otel.StatMetricsConfig{
			Metrics:     &s.cfg.OTELMetrics,
			SelectorCfg: selectorCfg,
			CommonCfg:   &s.cfg.Metrics,
		}, filteredStats), swarm.WithID("OTelExporter"))
	}

	if s.cfg.Stats.Export.FlowLogs() {
		swi.Add(otel.StatFlowLogsExporterProvider(s.ctxInfo, &otel.StatFlowLogsConfig{
			Logs:        &s.cfg.Logs,
			Interval:    s.cfg.OTELMetrics.GetInterval(),
			MaxRecords:  s.cfg.Stats.FlowLogsMaxRecords,
			SelectorCfg: selectorCfg,
			CommonCfg:   &s.cfg.Metrics,
		}, filteredStats), swarm.WithID("OTelFlowLogsExporter"))
	}

	swi.Add(prom.StatsPrometheusEndpoint(s.ctxInfo, &prom.StatsPrometheusConfig{
		Config:      &s.cfg.Prometheus,
		SelectorCfg: selectorCfg,
		CommonCfg:   &s.cfg.Metrics,
	}, filteredStats), swarm.WithID("PrometheusExporter"))

	swi.Add(swarm.DirectInstance(export.StatPrinterProvider(s.cfg.Stats.Print, filteredStats)),
		swarm.WithID("StatPrinter"))

	return swi.Instance(ctx)
}
