// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/geoip"
	"go.opentelemetry.io/obi/pkg/internal/pipe/rdns"
)

// TODO: see if there is a way to merge common fields with NetworkConfig
type StatsConfig struct {
	// AgentIP allows overriding the reported Agent IP address on each stat.
	AgentIP string `yaml:"agent_ip" env:"OTEL_EBPF_STATS_AGENT_IP" validate:"omitempty,ip" jsonschema:"type=string,format=ip"`
	// AgentIPIface specifies which interface should the agent pick the IP address from in order to
	// report it in the AgentIP field on each stat. Accepted values are: external (default), local,
	// or name:<interface name> (e.g. name:eth0).
	// If the AgentIP configuration property is set, this property has no effect.
	AgentIPIface AgentTypeIface `yaml:"agent_ip_iface" env:"OTEL_EBPF_STATS_AGENT_IP_IFACE" validate:"agentIPIface"`
	// AgentIPType specifies which type of IP address (IPv4 or IPv6 or any) should the agent report
	// in the AgentID field of each stat. Accepted values are: any (default), ipv4, ipv6.
	// If the AgentIP configuration property is set, this property has no effect.
	AgentIPType string `yaml:"agent_ip_type" env:"OTEL_EBPF_STATS_AGENT_IP_TYPE" validate:"omitempty,oneof=any ipv4 ipv6" jsonschema:"type=string,enum=any,enum=ipv4,enum=ipv6"`
	// Interfaces contains the interface names from where stats will be collected. If empty, the agent
	// will fetch all the interfaces in the system, excepting the ones listed in ExcludeInterfaces.
	// If an entry is enclosed by slashes (e.g. `/br-/`), it will match as regular expression,
	// otherwise it will be matched as a case-sensitive string.

	// CIDRs list, to be set as the "src.cidr" and "dst.cidr"
	// attribute as a function of the source and destination IP addresses.
	// If an IP does not match any address here, the attributes won't be set.
	// If an IP matches multiple CIDR definitions, the stat will be decorated with the
	// narrowest CIDR. By this reason, you can safely add a 0.0.0.0/0 entry to group there
	// all the traffic that does not match any of the other CIDRs.
	CIDRs cidr.Definitions `yaml:"cidrs" env:"OTEL_EBPF_STATS_CIDRS"`
	// Enables the calculation of tcp srtt of a given instrumented service

	// ReverseDNS allows stats that haven't been previously decorated with any source/destination name
	// to override the name with the network hostname of the source and destination IPs.
	// This is an experimental feature and it is not guaranteed to work on most virtualized environments
	// for external traffic.
	ReverseDNS rdns.ReverseDNS `yaml:"reverse_dns"`
	// Print enables printing the stats to the Standard Output
	Print bool `yaml:"print_stats" env:"OTEL_EBPF_STATS_PRINT_STATS" validate:"boolean"`

	GeoIP geoip.GeoIP `yaml:"geo_ip"`

	// CollapseInboundPublic reports the public address of the clients of the servers of this
	// host as "external", in the dst.address, dst.name and dst.pre_nat.address attributes: the
	// clients on the internet of a server are then one series instead of one per client
	CollapseInboundPublic bool `yaml:"collapse_inbound_public" env:"OTEL_EBPF_STATS_COLLAPSE_INBOUND_PUBLIC" validate:"boolean"`

	// Export selects how the stats leave OBI: as the obi.stat.* metrics (metrics, the default),
	// as flow log records (flow_logs), or both
	Export StatsExport `yaml:"export" env:"OTEL_EBPF_STATS_EXPORT" validate:"omitempty,oneof=metrics flow_logs both" jsonschema:"type=string,enum=metrics,enum=flow_logs,enum=both"`

	// FlowLogsMaxRecords caps the flow log records of an interval: once it is reached, the stats
	// of new flows are dropped and counted in obi.stats.flow_logs.dropped, while the existing
	// flows keep adding up
	FlowLogsMaxRecords int `yaml:"flow_logs_max_records" env:"OTEL_EBPF_STATS_FLOW_LOGS_MAX_RECORDS" validate:"gt=0"`

	// SocketTraffic configures the obi.stat.bytes and obi.stat.packets metrics
	// (stats_socket_bytes and stats_socket_packets features)
	SocketTraffic config.SocketTrafficConfig `yaml:"socket_traffic"`
}

var DefaultStatsConfig = StatsConfig{
	AgentIPIface: "external",
	AgentIPType:  "any",
	ReverseDNS: rdns.ReverseDNS{
		Type:     rdns.ReverseDNSNone,
		CacheLen: 256,
		CacheTTL: time.Hour,
	},
	GeoIP: geoip.GeoIP{
		CacheLen: 512,
		CacheTTL: time.Hour,
	},
	FlowLogsMaxRecords: 100_000,
	SocketTraffic: config.SocketTrafficConfig{
		Protocols:    []string{config.SocketTrafficTCP, config.SocketTrafficUDP},
		ReadInterval: 10 * time.Second,
		MaxEntries:   1 << 16,
	},
}

// StatsExport selects the signals of the stats: metrics, flow log records, or both
type StatsExport string

const (
	StatsExportMetrics  StatsExport = "metrics"
	StatsExportFlowLogs StatsExport = "flow_logs"
	StatsExportBoth     StatsExport = "both"
)

// Metrics tells whether the stats are exported as metrics: the default
func (e StatsExport) Metrics() bool {
	return e == "" || e == StatsExportMetrics || e == StatsExportBoth
}

// FlowLogs tells whether the stats are exported as flow log records
func (e StatsExport) FlowLogs() bool {
	return e == StatsExportFlowLogs || e == StatsExportBoth
}
