package servertest_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/appctype"
	"tailscale.com/types/netmap"
)

// Exercise the control-plane path, including changes to the packet filter
// without changes to the self CapMap, and removal of the last application.
func TestMagicIPPolicyReload(t *testing.T) {
	t.Parallel()

	const (
		empty  = `{"tagOwners":{"tag:connector":[], "tag:client":[]}, "grants":[]}`
		policy = `{
			"tagOwners":{"tag:connector":[], "tag:client":[]},
			"nodeAttrs":[{"target":["*"], "app":{"tailscale.com/app-connectors":[
				{"name":"demo", "mode":"magicip", "domains":["*.example.com"], "connectors":["tag:connector"]}
			]}}],
			"grants":[{"src":["tag:client"], "dst":["appc:demo"], "ip":["tcp:443"]}]
		}`
		apps  = "tailscale.com/app-connectors"
		pools = "tailscale.com/app-connectors-experimental-ippools"
	)

	srv := servertest.NewServer(t)
	reloadPolicy(t, srv, empty)
	connector := servertest.NewClient(t, srv, "connector", servertest.WithTags("tag:connector"))
	client := servertest.NewClient(t, srv, "client", servertest.WithTags("tag:client"))
	other := servertest.NewClient(t, srv, "other")

	reloadPolicy(t, srv, policy)

	for _, c := range []*servertest.TestClient{client, connector, other} {
		c.WaitForCondition(t, "app definition and address pools", 10*time.Second, func(nm *netmap.NetworkMap) bool {
			return hasCap(nm, apps) && hasCap(nm, pools)
		})

		caps := c.Netmap().SelfNode.CapMap()
		defs, err := tailcfg.UnmarshalNodeCapViewJSON[appctype.AppConnectorAttr](caps, apps)
		require.NoError(t, err)
		require.Len(t, defs, 1)
		assert.Equal(t, "demo", defs[0].Name)

		ranges, err := tailcfg.UnmarshalNodeCapViewJSON[appctype.Conn25PoolsAttr](caps, pools)
		require.NoError(t, err)
		require.Len(t, ranges, 1)
		assert.NotEmpty(t, ranges[0].V4MagicIPPool)
	}

	waitForPort := func(port tailcfg.RawMessage) {
		t.Helper()

		connector.WaitForCondition(t, "connector grant "+string(port), 10*time.Second, func(nm *netmap.NetworkMap) bool {
			for _, match := range nm.PacketFilter {
				for _, capability := range match.Caps {
					if capability.Cap == peercap.Conn25Prefix.ToAttribute("demo") && slices.Equal(capability.Values, []tailcfg.RawMessage{port}) {
						return true
					}
				}
			}

			return false
		})
	}

	waitForPort(`"tcp:443"`)
	client.WaitForPeers(t, 1, 10*time.Second)
	require.Len(t, client.Netmap().Peers, 1)
	assert.Equal(t, connector.Netmap().SelfNode.ID(), client.Netmap().Peers[0].ID())
	assert.Empty(t, other.Netmap().Peers)

	reloadPolicy(t, srv, strings.Replace(policy, "tcp:443", "udp:443", 1))
	waitForPort(`"udp:443"`)

	reloadPolicy(t, srv, empty)

	for _, c := range []*servertest.TestClient{client, connector, other} {
		c.WaitForCondition(t, "app and permissions withdrawn", 10*time.Second, func(nm *netmap.NetworkMap) bool {
			return nm != nil && nm.SelfNode.Valid() && !hasCap(nm, apps) && !hasCap(nm, pools) &&
				len(nm.Peers) == 0 && !hasCapMatches(nm.PacketFilter)
		})
	}
}
