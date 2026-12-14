package v2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/appctype"
	"tailscale.com/util/dnsname"
)

const (
	conn25Apps  nodecap.Cap = "tailscale.com/app-connectors"
	conn25Pools nodecap.Cap = "tailscale.com/app-connectors-experimental-ippools"
)

var errMagicIP = errors.New("invalid MagicIP policy")

// NodeApps is the structured app part of nodeAttrs. Keep the wire-only
// address pools and the generated peer capabilities out of the policy.
type NodeApps struct {
	Connectors []appctype.AppConnectorAttr `json:"tailscale.com/app-connectors"`
}

// UnmarshalJSONFrom keeps appc: out of the IP alias grammar. An application
// can be a grant destination, never a source, SSH target or subnet.
func (g *Grant) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type plain Grant

	wire := struct {
		*plain

		Dst []string `json:"dst"`
	}{plain: (*plain)(g)}

	err := json.UnmarshalDecode(dec, &wire)
	if err != nil {
		return err
	}

	if wire.Dst != nil {
		g.Destinations = make(Aliases, 0, len(wire.Dst))
	}

	for _, raw := range wire.Dst {
		dst := strings.TrimSpace(raw)
		if name, ok := strings.CutPrefix(dst, "appc:"); ok {
			g.AppDestinations = append(g.AppDestinations, name)
			continue
		}

		alias, err := parseAlias(dst)
		if err != nil {
			return err
		}

		g.Destinations = append(g.Destinations, alias)
	}

	return nil
}

// MarshalJSONTo preserves the policy syntax even after the grant was compiled.
func (g *Grant) MarshalJSONTo(enc *jsontext.Encoder) error {
	type plain Grant

	if len(g.AppDestinations) == 0 {
		return json.MarshalEncode(enc, (*plain)(g))
	}

	dst := make([]string, 0, len(g.Destinations)+len(g.AppDestinations))
	for _, alias := range g.Destinations {
		dst = append(dst, alias.String())
	}

	for _, name := range g.AppDestinations {
		dst = append(dst, "appc:"+name)
	}

	return json.MarshalEncode(enc, struct {
		*plain

		Dst []string `json:"dst"`
	}{(*plain)(g), dst})
}

func (p *Policy) magicIPConnectors() (map[string]Aliases, error) {
	apps := make(map[string]Aliases)
	domains := make(map[string]string)

	for _, na := range p.NodeAttrs {
		if na.App == nil {
			continue
		}

		if len(na.Targets) == 0 || len(na.App.Connectors) == 0 {
			return nil, fmt.Errorf("%w: nodeAttrs.app requires at least one target and one application", errMagicIP)
		}

		for _, app := range na.App.Connectors {
			if _, exists := apps[app.Name]; exists || dnsname.ValidLabel(app.Name) != nil || app.Name != strings.ToLower(app.Name) {
				return nil, fmt.Errorf("%w: invalid or duplicate application name %q", errMagicIP, app.Name)
			}

			if app.Mode != appctype.MagicIP || len(app.Routes) != 0 || len(app.Domains) == 0 || len(app.Connectors) == 0 {
				return nil, fmt.Errorf("%w: %q requires mode magicip, domains, connector tags and no subnet routes", errMagicIP, app.Name)
			}

			tags := make(Aliases, 0, len(app.Connectors))
			for _, connector := range app.Connectors {
				tag := Tag(connector)
				if tag.Validate() != nil || p.TagOwners.Contains(&tag) != nil {
					return nil, fmt.Errorf("%w: %q requires a defined connector tag, got %q", errMagicIP, app.Name, connector)
				}

				tags = append(tags, &tag)
			}

			for _, domain := range app.Domains {
				suffix := strings.TrimPrefix(domain, "*.")

				_, ipErr := netip.ParseAddr(suffix)
				if ipErr == nil || !strings.Contains(suffix, ".") || strings.HasSuffix(suffix, ".") ||
					strings.HasPrefix(suffix, ".") || dnsname.ValidHostname(suffix) != nil {
					return nil, fmt.Errorf("%w: invalid domain %q", errMagicIP, domain)
				}

				suffix = strings.ToLower(suffix)
				if owner, exists := domains[suffix]; exists && owner != app.Name {
					return nil, fmt.Errorf("%w: domain %q also belongs to %q", errMagicIP, domain, owner)
				}

				domains[suffix] = app.Name
			}

			apps[app.Name] = tags
		}
	}

	// Clients install suffix-based DNS routes. Do not let two apps claim
	// the same subtree, independent of declaration order.
	for domain, owner := range domains {
		for parent := domain; parent != ""; {
			_, parent, _ = strings.Cut(parent, ".")
			if other, exists := domains[parent]; exists && other != owner {
				return nil, fmt.Errorf("%w: domain %q overlaps %q in %q", errMagicIP, domain, parent, other)
			}
		}
	}

	return apps, nil
}

// Each app's grant names only its own connectors. The ip list describes
// traffic to the app, never inbound access to a connector's own addresses.
func (p *Policy) appConnectorGrants(apps map[string]Aliases) []Grant {
	var grants []Grant

	for _, g := range p.Grants {
		if len(g.AppDestinations) == 0 {
			continue
		}

		ports := conn25Ports(g.InternetProtocols)
		for _, name := range g.AppDestinations {
			grants = append(grants, Grant{
				Sources:      g.Sources,
				Destinations: apps[name],
				App:          tailcfg.PeerCapMap{peercap.Conn25Prefix.ToAttribute(name): ports},
			})
		}
	}

	return grants
}

func conn25Ports(protocols []ProtocolPort) []tailcfg.RawMessage {
	values := make([]tailcfg.RawMessage, 0, len(protocols))
	for _, ipp := range protocols {
		var proto int
		if numbers := ipp.Protocol.toIANAProtocolNumbers(); len(numbers) != 0 {
			proto = numbers[0]
		}

		for _, ports := range ipp.Ports {
			r := tailcfg.ProtoPortRange{Proto: proto, Ports: ports}
			values = append(values, tailcfg.RawMessage(strconv.Quote(r.String())))
		}
	}

	return values
}

// MagicIPs are the client-visible Tailscale ranges. Transit addresses are
// internal to the client/connector mapping, outside Headscale's node pools.
var (
	magicIPv4   = netip.MustParsePrefix("87.81.192.0/20")
	magicIPv6   = netip.MustParsePrefix("2606:b740:0:c025::/64")
	transitIPv4 = netip.MustParsePrefix("169.254.64.0/20")
	transitIPv6 = netip.MustParsePrefix("fd25:6d61:6769:6300::/64")
)

func (a *NodeApps) magicIPValues() ([]tailcfg.RawMessage, error) {
	apps := make([]tailcfg.RawMessage, 0, len(a.Connectors))
	for _, app := range a.Connectors {
		raw, err := tailcfg.MarshalCapJSON(app)
		if err != nil {
			return nil, fmt.Errorf("marshalling MagicIP app %q: %w", app.Name, err)
		}

		apps = append(apps, raw)
	}

	return apps, nil
}

func magicIPPools() ([]tailcfg.RawMessage, error) {
	pools, err := tailcfg.MarshalCapJSON(appctype.Conn25PoolsAttr{
		V4MagicIPPool:   []netipx.IPRange{netipx.RangeOfPrefix(magicIPv4)},
		V4TransitIPPool: []netipx.IPRange{netipx.RangeOfPrefix(transitIPv4)},
		V6MagicIPPool:   []netipx.IPRange{netipx.RangeOfPrefix(magicIPv6)},
		V6TransitIPPool: []netipx.IPRange{netipx.RangeOfPrefix(transitIPv6)},
	})
	if err != nil {
		return nil, fmt.Errorf("marshalling MagicIP pools: %w", err)
	}

	return []tailcfg.RawMessage{pools}, nil
}

func checkMagicIPPools(node types.NodeView, ips []netip.Addr) error {
	for _, prefix := range [...]netip.Prefix{magicIPv4, magicIPv6, transitIPv4, transitIPv6} {
		if slices.ContainsFunc(ips, prefix.Contains) {
			return fmt.Errorf("%w: pool %s overlaps node %d", errMagicIP, prefix, node.ID())
		}

		for _, route := range node.ApprovedRoutes().All() {
			if route.Bits() != 0 && prefix.Overlaps(route) {
				return fmt.Errorf("%w: pool %s overlaps approved route %s on node %d", errMagicIP, prefix, route, node.ID())
			}
		}
	}

	return nil
}
