// Package upnp asks a UPnP Internet Gateway Device on the local network for a UDP port mapping and keeps it alive.
package upnp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ssdpAddr     = "239.255.255.250:1900"
	maxBody      = 256 << 10
	httpTimeout  = 3 * time.Second
	portAttempts = 5
	randPortLow  = 20000
	randPortHigh = 60000
)

var searchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
}

var serviceTypes = []string{
	"urn:schemas-upnp-org:service:WANIPConnection:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
	"urn:schemas-upnp-org:service:WANPPPConnection:1",
}

var (
	search       = ssdpSearch
	allowed      = isPrivateIPv4
	searchWindow = 2500 * time.Millisecond
	resendDelay  = 300 * time.Millisecond
)

var errNoGateway = errors.New("upnp: no gateway found")

// Gateway is one Internet Gateway Device found on the local network.
type Gateway struct {
	controlURL  string
	serviceType string
	local       netip.Addr
	router      netip.Addr
	client      *http.Client
}

type responder struct {
	src      netip.Addr
	location string
}

type soapError struct {
	Code int
	Desc string
}

func (e *soapError) Error() string {
	return fmt.Sprintf("upnp: SOAP fault %d (%s)", e.Code, e.Desc)
}

func isPrivateIPv4(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && a.IsPrivate()
}

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10")
	thisNet  = netip.MustParsePrefix("0.0.0.0/8")
	reserved = netip.MustParsePrefix("240.0.0.0/4")
)

func isPublicIPv4(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && !a.IsPrivate() && !cgnat.Contains(a) && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!a.IsMulticast() && !a.IsUnspecified() && !thisNet.Contains(a) && !reserved.Contains(a)
}

// Discover looks for a gateway on the network that local (this machine's address there) belongs to.
func Discover(ctx context.Context, local netip.Addr) (*Gateway, error) {
	local = local.Unmap()
	if !local.Is4() || !allowed(local) {
		return nil, fmt.Errorf("upnp: local address %v is not a private IPv4 address", local)
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found, err := search(sctx, local)
	if err != nil {
		return nil, fmt.Errorf("upnp: SSDP search: %w", err)
	}
	seen := map[responder]bool{}
	var lastErr error
	for r := range found {
		if seen[r] {
			continue
		}
		seen[r] = true
		gw, err := probe(ctx, local, r)
		if err == nil {
			return gw, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %w", errNoGateway, lastErr)
	}
	return nil, errNoGateway
}

func ssdpSearch(ctx context.Context, local netip.Addr) (<-chan responder, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return nil, err
	}
	_ = setMulticastInterface(conn, local)
	dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ssdpAddr))
	ctx, cancel := context.WithTimeout(ctx, searchWindow)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	go func() {
		for round := 0; round < 2; round++ {
			for _, st := range searchTargets {
				msg := "M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpAddr + "\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
				if _, err := conn.WriteToUDP([]byte(msg), dst); err != nil && ctx.Err() != nil {
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(resendDelay):
			}
		}
	}()
	out := make(chan responder)
	go func() {
		defer close(out)
		defer cancel()
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			loc, ok := parseSSDPResponse(buf[:n])
			if !ok {
				continue
			}
			select {
			case out <- responder{src: from.Addr().Unmap(), location: loc}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

func parseSSDPResponse(b []byte) (string, bool) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	return loc, loc != ""
}

func checkURL(raw string, host netip.Addr) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("upnp: bad URL %q: %w", raw, err)
	}
	if u.Scheme != "http" || u.User != nil || u.Host == "" {
		return nil, fmt.Errorf("upnp: refusing URL %q: not a plain http URL", raw)
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil || !a.Is4() {
		return nil, fmt.Errorf("upnp: refusing URL %q: host is not a literal IPv4 address", raw)
	}
	if a != host {
		return nil, fmt.Errorf("upnp: refusing URL %q: host is not the responder %v", raw, host)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("upnp: refusing URL %q: bad port", raw)
		}
	}
	return u, nil
}

func newClient(local netip.Addr) *http.Client {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: local.AsSlice()}, Timeout: httpTimeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil || !ap.Addr().Is4() || !allowed(ap.Addr()) {
				return nil, fmt.Errorf("upnp: refusing to connect to %s", addr)
			}
			return d.DialContext(ctx, "tcp4", addr)
		},
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  httpTimeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func readBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, fmt.Errorf("upnp: response larger than %d bytes", maxBody)
	}
	return b, nil
}

func decodeXML(b []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = charsetReader
	return d.Decode(v)
}

// Some routers declare ISO-8859-1 descriptions; encoding/xml rejects any non-UTF-8 charset unless given a reader.
func charsetReader(label string, r io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "us-ascii", "ascii":
		return r, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "windows-1252":
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		rs := make([]rune, len(b))
		for i, c := range b {
			rs[i] = rune(c)
		}
		return strings.NewReader(string(rs)), nil
	}
	return nil, fmt.Errorf("unsupported charset %q", label)
}

type xmlRoot struct {
	URLBase string    `xml:"URLBase"`
	Device  xmlDevice `xml:"device"`
}

type xmlDevice struct {
	DeviceType string       `xml:"deviceType"`
	Services   []xmlService `xml:"serviceList>service"`
	Devices    []xmlDevice  `xml:"deviceList>device"`
}

type xmlService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

func (d *xmlDevice) find(serviceType string) (xmlService, bool) {
	for _, s := range d.Services {
		if strings.TrimSpace(s.ServiceType) == serviceType {
			return s, true
		}
	}
	for i := range d.Devices {
		if s, ok := d.Devices[i].find(serviceType); ok {
			return s, true
		}
	}
	return xmlService{}, false
}

func probe(ctx context.Context, local netip.Addr, r responder) (*Gateway, error) {
	src := r.src.Unmap()
	if !src.Is4() || !allowed(src) {
		return nil, fmt.Errorf("upnp: ignoring responder %v: not a private IPv4 address", src)
	}
	loc, err := checkURL(r.location, src)
	if err != nil {
		return nil, err
	}
	client := newClient(local)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp: device description: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upnp: device description: HTTP %d", resp.StatusCode)
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("upnp: device description: %w", err)
	}
	var root xmlRoot
	if err := decodeXML(body, &root); err != nil {
		return nil, fmt.Errorf("upnp: device description: %w", err)
	}
	var svc xmlService
	found := false
	for _, st := range serviceTypes {
		if svc, found = root.Device.find(st); found {
			break
		}
	}
	if !found {
		return nil, errors.New("upnp: device description has no WAN connection service")
	}
	ctlRaw := strings.TrimSpace(svc.ControlURL)
	if ctlRaw == "" {
		return nil, errors.New("upnp: device description has an empty controlURL")
	}
	base := loc
	if s := strings.TrimSpace(root.URLBase); s != "" {
		b, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("upnp: bad URLBase %q: %w", s, err)
		}
		base = loc.ResolveReference(b)
	}
	ref, err := url.Parse(ctlRaw)
	if err != nil {
		return nil, fmt.Errorf("upnp: bad controlURL %q: %w", ctlRaw, err)
	}
	ctl, err := checkURL(base.ResolveReference(ref).String(), src)
	if err != nil {
		return nil, err
	}
	return &Gateway{
		controlURL:  ctl.String(),
		serviceType: strings.TrimSpace(svc.ServiceType),
		local:       local,
		router:      src,
		client:      client,
	}, nil
}

type soapEnvelope struct {
	Body struct {
		Fault *struct {
			String string `xml:"faultstring"`
			Detail struct {
				Err struct {
					Code string `xml:"errorCode"`
					Desc string `xml:"errorDescription"`
				} `xml:"UPnPError"`
			} `xml:"detail"`
		} `xml:"Fault"`
		Elems []struct {
			XMLName xml.Name
			Args    []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"Body"`
}

func (g *Gateway) soap(ctx context.Context, action string, args ...string) (map[string]string, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:`)
	b.WriteString(action)
	b.WriteString(` xmlns:u="`)
	xml.EscapeText(&b, []byte(g.serviceType))
	b.WriteString(`">`)
	for i := 0; i+1 < len(args); i += 2 {
		b.WriteString("<" + args[i] + ">")
		xml.EscapeText(&b, []byte(args[i+1]))
		b.WriteString("</" + args[i] + ">")
	}
	b.WriteString("</u:" + action + "></s:Body></s:Envelope>\r\n")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.controlURL, strings.NewReader(b.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+g.serviceType+"#"+action+`"`)
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp: %s: %w", action, err)
	}
	defer resp.Body.Close()
	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("upnp: %s: %w", action, err)
	}
	var env soapEnvelope
	perr := decodeXML(body, &env)
	if perr == nil && env.Body.Fault != nil {
		f := env.Body.Fault
		code, _ := strconv.Atoi(strings.TrimSpace(f.Detail.Err.Code))
		desc := strings.TrimSpace(f.Detail.Err.Desc)
		if desc == "" {
			desc = strings.TrimSpace(f.String)
		}
		return nil, &soapError{Code: code, Desc: desc}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upnp: %s: HTTP %d", action, resp.StatusCode)
	}
	if perr != nil {
		return nil, fmt.Errorf("upnp: %s: %w", action, perr)
	}
	for _, e := range env.Body.Elems {
		if e.XMLName.Local != action+"Response" {
			continue
		}
		out := make(map[string]string, len(e.Args))
		for _, a := range e.Args {
			out[a.XMLName.Local] = strings.TrimSpace(a.Value)
		}
		return out, nil
	}
	return nil, fmt.Errorf("upnp: %s: no response element", action)
}

func (g *Gateway) ExternalIP(ctx context.Context) (netip.Addr, error) {
	out, err := g.soap(ctx, "GetExternalIPAddress")
	if err != nil {
		return netip.Addr{}, err
	}
	s := out["NewExternalIPAddress"]
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("upnp: gateway reports external address %q", s)
	}
	return a.Unmap(), nil
}

// Map asks for UDP external port -> internal. It prefers external port == internal port, tries a few other
// ports on a conflict, and falls back to a permanent lease if the router only supports those.
// It returns the external port granted and the lease actually obtained (0 = permanent).
func (g *Gateway) Map(ctx context.Context, internal netip.AddrPort, lease time.Duration, description string) (external uint16, got time.Duration, err error) {
	return g.mapPort(ctx, internal, internal.Port(), lease, description)
}

func (g *Gateway) mapPort(ctx context.Context, internal netip.AddrPort, prefer uint16, lease time.Duration, description string) (uint16, time.Duration, error) {
	client := internal.Addr().Unmap()
	if !client.Is4() || internal.Port() == 0 {
		return 0, 0, fmt.Errorf("upnp: cannot map to %v", internal)
	}
	if lease < 0 {
		lease = 0
	}
	ext := prefer
	if ext == 0 {
		ext = internal.Port()
	}
	conflicts := 0
	for {
		err := g.addPortMapping(ctx, ext, client, internal.Port(), lease, description)
		if err == nil {
			return ext, lease, nil
		}
		var se *soapError
		if !errors.As(err, &se) {
			return 0, 0, err
		}
		switch {
		case se.Code == 725 && lease != 0:
			lease = 0
			continue
		case se.Code == 718 && conflicts < portAttempts:
			conflicts++
			ext = uint16(randPortLow + rand.IntN(randPortHigh-randPortLow+1))
			continue
		}
		return 0, 0, err
	}
}

func (g *Gateway) addPortMapping(ctx context.Context, ext uint16, client netip.Addr, port uint16, lease time.Duration, description string) error {
	secs := uint64(lease / time.Second)
	if lease > 0 && secs == 0 {
		secs = 1
	}
	secs = min(secs, math.MaxUint32)
	_, err := g.soap(ctx, "AddPortMapping",
		"NewRemoteHost", "",
		"NewExternalPort", strconv.Itoa(int(ext)),
		"NewProtocol", "UDP",
		"NewInternalPort", strconv.Itoa(int(port)),
		"NewInternalClient", client.String(),
		"NewEnabled", "1",
		"NewPortMappingDescription", description,
		"NewLeaseDuration", strconv.FormatUint(secs, 10),
	)
	return err
}

func (g *Gateway) Unmap(ctx context.Context, external uint16) error {
	_, err := g.soap(ctx, "DeletePortMapping",
		"NewRemoteHost", "",
		"NewExternalPort", strconv.Itoa(int(external)),
		"NewProtocol", "UDP",
	)
	var se *soapError
	if errors.As(err, &se) && se.Code == 714 {
		return nil
	}
	return err
}
