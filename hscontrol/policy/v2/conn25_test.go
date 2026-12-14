package v2

import (
	"encoding/json/v2"
	"net/netip"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/appctype"
)

const magicIPPolicy = `{
	"tagOwners": {"tag:server": [], "tag:client": [], "tag:prod": []},
	"nodeAttrs": [
		{"target": ["*"], "app": {"tailscale.com/app-connectors": [
			{"name":"demo", "mode":"magicip", "domains":["example.com","*.example.com"], "connectors":["tag:server"]}
		]}},
		{"target": ["*"], "app": {"tailscale.com/app-connectors": [
			{"name":"files", "mode":"magicip", "domains":["files.example.org"], "connectors":["tag:prod"]}
		]}},
		{"target": ["tag:client"], "attr": ["randomize-client-port"]}
	],
	"grants": [
		{"src":["tag:client"], "dst":["appc:demo","appc:files"], "ip":["tcp:443","udp:9000-9100"]}
	]
}`

func TestMagicIPCapabilities(t *testing.T) {
	t.Parallel()

	users := nodeAttrsTestUsers()
	nodes := nodeAttrsTestNodes(users)
	pm, err := NewPolicyManager([]byte(magicIPPolicy), users, nodes.ViewSlice())
	require.NoError(t, err)

	for _, n := range nodes {
		caps := pm.NodeCapMap(n.ID)
		require.Len(t, caps[conn25Apps], 2)
		require.Len(t, caps[conn25Pools], 1)

		var app appctype.AppConnectorAttr

		err = json.Unmarshal([]byte(caps[conn25Apps][0]), &app)
		require.NoError(t, err)
		assert.Equal(t, appctype.MagicIP, app.Mode)
		assert.Equal(t, "demo", app.Name)
		assert.Equal(t, []string{"tag:server"}, app.Connectors)

		var pools appctype.Conn25PoolsAttr

		err = json.Unmarshal([]byte(caps[conn25Pools][0]), &pools)
		require.NoError(t, err)
		assert.Equal(t, []netipx.IPRange{netipx.RangeOfPrefix(magicIPv4)}, pools.V4MagicIPPool)
		assert.Equal(t, []netipx.IPRange{netipx.RangeOfPrefix(magicIPv6)}, pools.V6MagicIPPool)
		assert.Equal(t, []netipx.IPRange{netipx.RangeOfPrefix(transitIPv4)}, pools.V4TransitIPPool)
		assert.Equal(t, []netipx.IPRange{netipx.RangeOfPrefix(transitIPv6)}, pools.V6TransitIPPool)

		_, randomized := caps[nodecap.RandomizeClientPort]
		assert.Equal(t, n.ID == 4, randomized)
	}

	rules, _ := pm.Filter()
	require.Len(t, rules, 2)

	for i, name := range []string{"demo", "files"} {
		rule := rules[i]
		assert.ElementsMatch(t, []string{"100.64.0.4", "fd7a:115c:a1e0::4"}, rule.SrcIPs)
		assert.Empty(t, rule.DstPorts, "app access must not open the connector's own ports")
		require.Len(t, rule.CapGrant, 1)

		grant := rule.CapGrant[0]
		assert.Equal(t, tailcfg.PeerCapMap{
			peercap.Conn25Prefix.ToAttribute(name): {`"tcp:443"`, `"udp:9000-9100"`},
		}, grant.CapMap)
		assert.ElementsMatch(t, nodes[2+i*2].Prefixes(), grant.Dsts)
	}
}

func TestMagicIPPolicyValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, from, to string }{
		{"unknown app", "appc:demo", "appc:other"},
		{"app source", `"src":["tag:client"]`, `"src":["appc:demo"]`},
		{"via", `"ip":`, `"via":["tag:prod"], "ip":`},
		{"raw app grant", `"ip":`, `"app":{"example.com/cap":[{}]}, "ip":`},
		{"reserved capability", `"dst":["appc:demo","appc:files"]`, `"dst":["tag:server"],"app":{"tailscale.com/cap/conn25/demo":["*"]}`},
		{"missing target", `"target": ["*"]`, `"target":[]`},
		{"raw pools", "randomize-client-port", string(conn25Pools)},
		{"raw app", "randomize-client-port", string(conn25Apps)},
		{"pool override", "tailscale.com/app-connectors", string(conn25Pools)},
		{"unknown app field", `"name":"demo"`, `"name":"demo","unknown":true`},
		{"unknown connector", `"connectors":["tag:server"]`, `"connectors":["tag:unknown"]`},
		{"wildcard connector", `"connectors":["tag:server"]`, `"connectors":["*"]`},
		{"name", `"name":"demo"`, `"name":"Demo"`},
		{"duplicate", `"name":"files"`, `"name":"demo"`},
		{"subnet", "magicip", "subnet"},
		{"route", `"mode":"magicip"`, `"mode":"magicip","routes":["192.0.2.0/24"]`},
		{"bare wildcard", "*.example.com", "*"},
		{"TLD wildcard", "*.example.com", "*.com"},
		{"invalid wildcard", "*.example.com", "www.*.example.com"},
		{"URL", "files.example.org", "https://example.org"},
		{"IP", "files.example.org", "192.0.2.10"},
		{"overlapping domains", "files.example.org", "files.EXAMPLE.com"},
		{"duplicate domain", "files.example.org", "example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			policy := strings.Replace(magicIPPolicy, tc.from, tc.to, 1)
			require.NotEqual(t, magicIPPolicy, policy)

			_, err := ParsePolicy([]byte(policy))
			require.Error(t, err)
		})
	}
}

func TestMagicIPMixedGrantRoundTrip(t *testing.T) {
	t.Parallel()

	raw := strings.Replace(magicIPPolicy, `"appc:files"`, `"tag:prod"`, 1)
	raw = strings.Replace(raw, `"tcp:443","udp:9000-9100"`, `"*"`, 1)
	pol, err := ParsePolicy([]byte(raw))
	require.NoError(t, err)

	data, err := json.Marshal(pol)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "tailscale.com/cap/conn25")
	assert.Contains(t, string(data), "appc:demo")

	users := nodeAttrsTestUsers()
	pm, err := NewPolicyManager(data, users, nodeAttrsTestNodes(users).ViewSlice())
	require.NoError(t, err)

	rules, _ := pm.Filter()
	require.Len(t, rules, 2)
	require.NotEmpty(t, rules[0].DstPorts)

	for _, dst := range rules[0].DstPorts {
		assert.Contains(t, []string{"100.64.0.5", "fd7a:115c:a1e0::5"}, dst.IP)
	}

	require.Len(t, rules[1].CapGrant, 1)
	assert.Equal(t, tailcfg.PeerCapMap{"tailscale.com/cap/conn25/demo": {`"*"`}}, rules[1].CapGrant[0].CapMap)
}

func TestMagicIPPoolConflicts(t *testing.T) {
	t.Parallel()

	users := nodeAttrsTestUsers()
	nodes := nodeAttrsTestNodes(users)
	nodes[0].ApprovedRoutes = types.Prefixes{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	pol, err := ParsePolicy([]byte(magicIPPolicy))
	require.NoError(t, err)
	_, err = pol.compileNodeAttrs(users, nodes.ViewSlice())
	require.NoError(t, err)

	for _, prefix := range []netip.Prefix{magicIPv4, magicIPv6, transitIPv4, transitIPv6} {
		nodes[0].ApprovedRoutes = types.Prefixes{netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())}
		_, err = pol.compileNodeAttrs(users, nodes.ViewSlice())
		require.ErrorIs(t, err, errMagicIP)
	}

	nodes[0].ApprovedRoutes = nil
	nodes[0].IPv4 = new(magicIPv4.Addr())
	_, err = pol.compileNodeAttrs(users, nodes.ViewSlice())
	require.ErrorIs(t, err, errMagicIP)
}

func TestMagicIPPortSyntax(t *testing.T) {
	t.Parallel()

	raw := strings.Replace(magicIPPolicy, `"tcp:443","udp:9000-9100"`, `"443","tcp:*","17:9000-9100"`, 1)
	pol, err := ParsePolicy([]byte(raw))
	require.NoError(t, err)
	data, err := json.Marshal(pol)
	require.NoError(t, err)
	reloaded, err := ParsePolicy(data)
	require.NoError(t, err)

	users := nodeAttrsTestUsers()
	grants := reloaded.compileGrants(users, nodeAttrsTestNodes(users).ViewSlice())
	rules := globalFilterRules(grants)
	require.Len(t, rules, 2)
	require.Len(t, rules[0].CapGrant, 1)
	values := rules[0].CapGrant[0].CapMap["tailscale.com/cap/conn25/demo"]
	assert.Equal(t, []tailcfg.RawMessage{`"443"`, `"tcp:*"`, `"udp:9000-9100"`}, values)
}

func TestMagicIPScopedTargets(t *testing.T) {
	t.Parallel()

	raw := strings.Replace(magicIPPolicy, `"target": ["*"]`, `"target":["tag:server","100.64.0.4"]`, 1)
	raw = strings.Replace(raw, `"target": ["*"]`, `"target":["tag:prod","tag:client"]`, 1)
	users := nodeAttrsTestUsers()
	pm, err := NewPolicyManager([]byte(raw), users, nodeAttrsTestNodes(users).ViewSlice())
	require.NoError(t, err)

	for _, id := range []types.NodeID{1, 2} {
		assert.NotContains(t, pm.NodeCapMap(id), conn25Apps)
		assert.NotContains(t, pm.NodeCapMap(id), conn25Pools)
	}

	require.Len(t, pm.NodeCapMap(3)[conn25Apps], 1)
	assert.Contains(t, string(pm.NodeCapMap(3)[conn25Apps][0]), `"demo"`)
	require.Len(t, pm.NodeCapMap(5)[conn25Apps], 1)
	assert.Contains(t, string(pm.NodeCapMap(5)[conn25Apps][0]), `"files"`)
	assert.Len(t, pm.NodeCapMap(4)[conn25Apps], 2)
	assert.Len(t, pm.NodeCapMap(4)[conn25Pools], 1)
}
