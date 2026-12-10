// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"

import (
	"syscall"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

// FlowGetters are the attribute getters of a flow log record. A flow merges the stats of all
// the types of a connection, so the attributes that StatGetters only reads from some stat
// types must give the same value for each of them: the role and the transport.
func FlowGetters(name attr.Name) (attributes.Getter[*Stat, attribute.KeyValue], bool) {
	switch name {
	case attr.NetworkConnectionRole:
		return func(s *Stat) attribute.KeyValue {
			return attribute.String(string(attr.NetworkConnectionRole), networkTCPHandshakeRoleStr(s.flowRole()))
		}, true
	case attr.NetworkTransport:
		return func(s *Stat) attribute.KeyValue {
			if s.SocketTraffic != nil {
				return networkTransport(s.SocketTraffic.Transport)
			}
			// only the socket traffic stats have UDP rows: every other connection stat is TCP
			return networkTransport(syscall.IPPROTO_TCP)
		}, true
	}
	return StatGetters(name)
}

func (s *Stat) flowRole() uint8 {
	if s.SocketTraffic != nil {
		return s.SocketTraffic.Role
	}
	return s.tcpRole()
}
