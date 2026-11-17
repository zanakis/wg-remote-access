package upnp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

const wanIP1 = "urn:schemas-upnp-org:service:WANIPConnection:1"

type fakeMapping struct {
	client   string
	internal uint16
	lease    int
	desc     string
}

type fakeIGD struct {
	srv *httptest.Server

	mu            sync.Mutex
	externalIP    string
	conflict      map[uint16]bool
	conflictAll   bool
	permanentOnly bool
	mappings      map[uint16]fakeMapping
	adds          int
	deletes       int
	description   string
	urlBase       string
	controlURL    string
	serviceType   string
	controlBody   string
	redirectDesc  bool
	hang          atomic.Bool
}

func newFakeIGD(t *testing.T) *fakeIGD {
	t.Helper()
	f := &fakeIGD{
		externalIP:  "203.0.113.7",
		conflict:    map[uint16]bool{},
		mappings:    map[uint16]fakeMapping{},
		controlURL:  "/ctl/IPConn",
		serviceType: wanIP1,
	}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIGD) location() string { return f.srv.URL + "/rootDesc.xml" }

func (f *fakeIGD) set(fn func(f *fakeIGD)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeIGD) snapshot() (map[uint16]fakeMapping, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := make(map[uint16]fakeMapping, len(f.mappings))
	for k, v := range f.mappings {
		m[k] = v
	}
	return m, f.adds, f.deletes
}

func (f *fakeIGD) descriptionXML() string {
	if f.description != "" {
		return f.description
	}
	base := ""
	if f.urlBase != "" {
		base = "<URLBase>" + f.urlBase + "</URLBase>"
	}
	return `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>` + base + `
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList><service>
      <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
      <controlURL>/ctl/L3F</controlURL>
    </service></serviceList>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <serviceList><service>
        <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
        <controlURL>/ctl/CmnIfCfg</controlURL>
      </service></serviceList>
      <deviceList><device>
        <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
        <serviceList><service>
          <serviceType>` + f.serviceType + `</serviceType>
          <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
          <controlURL>` + f.controlURL + `</controlURL>
        </service></serviceList>
      </device></deviceList>
    </device></deviceList>
  </device>
</root>`
}

func (f *fakeIGD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.hang.Load() {
		// net/http only notices a client disconnect once the request body has been fully read.
		io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/rootDesc.xml":
		if f.redirectDesc {
			http.Redirect(w, r, "/other.xml", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, f.descriptionXML())
	case r.Method == http.MethodGet && r.URL.Path == "/other.xml":
		io.WriteString(w, f.descriptionXML())
	case r.Method == http.MethodPost && r.URL.Path == "/ctl/IPConn":
		f.control(w, r)
	default:
		http.NotFound(w, r)
	}
}

func soapArgs(r io.Reader) (map[string]string, error) {
	d := xml.NewDecoder(r)
	out := map[string]string{}
	var cur string
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = t.Name.Local
			out[cur] = ""
		case xml.CharData:
			if cur != "" {
				out[cur] += string(t)
			}
		case xml.EndElement:
			cur = ""
		}
	}
}

func writeFault(w http.ResponseWriter, code int, desc string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code, desc)
}

func writeOK(w http.ResponseWriter, service, action, inner string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	fmt.Fprintf(w, `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%sResponse xmlns:u="%s">%s</u:%sResponse></s:Body></s:Envelope>`, action, service, inner, action)
}

func (f *fakeIGD) control(w http.ResponseWriter, r *http.Request) {
	sa := strings.Trim(r.Header.Get("SOAPAction"), `"`)
	service, action, ok := strings.Cut(sa, "#")
	if !ok || service != f.serviceType {
		writeFault(w, 401, "Invalid Action")
		return
	}
	args, err := soapArgs(r.Body)
	if err != nil {
		writeFault(w, 402, "Invalid Args")
		return
	}
	if f.controlBody != "" {
		io.WriteString(w, f.controlBody)
		return
	}
	switch action {
	case "GetExternalIPAddress":
		writeOK(w, service, action, "<NewExternalIPAddress>"+f.externalIP+"</NewExternalIPAddress>")
	case "AddPortMapping":
		f.adds++
		ext, _ := strconv.Atoi(args["NewExternalPort"])
		internal, _ := strconv.Atoi(args["NewInternalPort"])
		lease, _ := strconv.Atoi(args["NewLeaseDuration"])
		if args["NewProtocol"] != "UDP" || args["NewEnabled"] != "1" || args["NewRemoteHost"] != "" || ext == 0 {
			writeFault(w, 402, "Invalid Args")
			return
		}
		if f.conflictAll || f.conflict[uint16(ext)] {
			writeFault(w, 718, "ConflictInMappingEntry")
			return
		}
		if old, ok := f.mappings[uint16(ext)]; ok && old.client != args["NewInternalClient"] {
			writeFault(w, 718, "ConflictInMappingEntry")
			return
		}
		if f.permanentOnly && lease != 0 {
			writeFault(w, 725, "OnlyPermanentLeasesSupported")
			return
		}
		f.mappings[uint16(ext)] = fakeMapping{client: args["NewInternalClient"], internal: uint16(internal), lease: lease, desc: args["NewPortMappingDescription"]}
		writeOK(w, service, action, "")
	case "DeletePortMapping":
		f.deletes++
		ext, _ := strconv.Atoi(args["NewExternalPort"])
		if _, ok := f.mappings[uint16(ext)]; !ok {
			writeFault(w, 714, "NoSuchEntryInArray")
			return
		}
		delete(f.mappings, uint16(ext))
		writeOK(w, service, action, "")
	default:
		writeFault(w, 401, "Invalid Action")
	}
}

func allowLoopback(t *testing.T) {
	t.Helper()
	old := allowed
	allowed = func(a netip.Addr) bool { return a.Unmap().IsLoopback() || isPrivateIPv4(a) }
	t.Cleanup(func() { allowed = old })
}

func stubSearch(t *testing.T, rs ...responder) {
	t.Helper()
	old := search
	search = func(context.Context, netip.Addr) (<-chan responder, error) {
		ch := make(chan responder, len(rs))
		for _, r := range rs {
			ch <- r
		}
		close(ch)
		return ch, nil
	}
	t.Cleanup(func() { search = old })
}

func discoverFake(t *testing.T, f *fakeIGD) *Gateway {
	t.Helper()
	allowLoopback(t)
	stubSearch(t, responder{src: loopback, location: f.location()})
	gw, err := Discover(context.Background(), loopback)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return gw
}

func TestIsPrivateIPv4(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":        true,
		"10.255.255.255":  true,
		"172.16.0.1":      true,
		"172.31.255.254":  true,
		"172.15.0.1":      false,
		"172.32.0.1":      false,
		"192.168.1.1":     true,
		"192.169.1.1":     false,
		"100.64.0.1":      false,
		"127.0.0.1":       false,
		"169.254.1.1":     false,
		"8.8.8.8":         false,
		"0.0.0.0":         false,
		"224.0.0.1":       false,
		"::ffff:10.0.0.1": true,
		"fd00::1":         false,
		"fe80::1":         false,
	}
	for s, want := range cases {
		if got := isPrivateIPv4(netip.MustParseAddr(s)); got != want {
			t.Errorf("isPrivateIPv4(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestIsPublicIPv4(t *testing.T) {
	cases := map[string]bool{
		"203.0.113.7":     true,
		"8.8.8.8":         true,
		"::ffff:8.8.8.8":  true,
		"10.1.2.3":        false,
		"172.20.0.1":      false,
		"192.168.50.1":    false,
		"100.64.0.1":      false,
		"100.127.255.254": false,
		"100.128.0.1":     true,
		"127.0.0.1":       false,
		"169.254.0.1":     false,
		"224.0.0.251":     false,
		"0.0.0.0":         false,
		"255.255.255.255": false,
		"2001:db8::1":     false,
	}
	for s, want := range cases {
		if got := isPublicIPv4(netip.MustParseAddr(s)); got != want {
			t.Errorf("isPublicIPv4(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestCheckURL(t *testing.T) {
	host := netip.MustParseAddr("192.168.1.1")
	cases := map[string]bool{
		"http://192.168.1.1:5000/rootDesc.xml":     true,
		"http://192.168.1.1/desc.xml":              true,
		"HTTP://192.168.1.1:49152/x":               true,
		"https://192.168.1.1:5000/rootDesc.xml":    false,
		"http://192.168.1.2:5000/rootDesc.xml":     false,
		"http://router.lan:5000/rootDesc.xml":      false,
		"http://192.168.1.1.evil.example/x":        false,
		"http://user@192.168.1.1:5000/x":           false,
		"http://[::ffff:192.168.1.1]:5000/x":       false,
		"http://0xc0a80101/x":                      false,
		"ftp://192.168.1.1/x":                      false,
		"/rootDesc.xml":                            false,
		"http://192.168.1.1:99999/x":               false,
		"http:192.168.1.1/x":                       false,
		"http://8.8.8.8/x":                         false,
		"http://192.168.1.1:5000@8.8.8.8/rootDesc": false,
	}
	for raw, want := range cases {
		_, err := checkURL(raw, host)
		if (err == nil) != want {
			t.Errorf("checkURL(%q): err = %v, want ok=%v", raw, err, want)
		}
	}
}

func TestProbeRejectsUntrustedResponders(t *testing.T) {
	ctx := context.Background()
	local := netip.MustParseAddr("192.168.1.10")
	cases := []responder{
		{src: netip.MustParseAddr("8.8.8.8"), location: "http://8.8.8.8/rootDesc.xml"},
		{src: netip.MustParseAddr("100.64.0.1"), location: "http://100.64.0.1/rootDesc.xml"},
		{src: netip.MustParseAddr("192.168.1.1"), location: "http://192.168.1.2/rootDesc.xml"},
		{src: netip.MustParseAddr("192.168.1.1"), location: "https://192.168.1.1/rootDesc.xml"},
		{src: netip.MustParseAddr("192.168.1.1"), location: "http://gateway.local/rootDesc.xml"},
		{src: netip.MustParseAddr("192.168.1.1"), location: "http://8.8.8.8/rootDesc.xml"},
	}
	for _, r := range cases {
		if _, err := probe(ctx, local, r); err == nil {
			t.Errorf("probe(%v, %q) accepted", r.src, r.location)
		}
	}
}

func TestDiscoverRejectsMismatchedLocation(t *testing.T) {
	f := newFakeIGD(t)
	allowLoopback(t)
	stubSearch(t,
		responder{src: netip.MustParseAddr("127.0.0.2"), location: f.location()},
		responder{src: loopback, location: strings.Replace(f.location(), "http://", "https://", 1)},
	)
	if _, err := Discover(context.Background(), loopback); !errors.Is(err, errNoGateway) {
		t.Fatalf("Discover: err = %v, want errNoGateway", err)
	}
	_, adds, _ := f.snapshot()
	if adds != 0 {
		t.Fatalf("fake was contacted")
	}
}

func TestParseSSDPResponse(t *testing.T) {
	good := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
		"USN: uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nEXT:\r\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.3\r\n" +
		"location: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n"
	loc, ok := parseSSDPResponse([]byte(good))
	if !ok || loc != "http://192.168.1.1:5000/rootDesc.xml" {
		t.Fatalf("parse good: %q %v", loc, ok)
	}
	for _, bad := range []string{
		"HTTP/1.1 200 OK\r\nST: x\r\n\r\n",
		"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1/x\r\n\r\n",
		"HTTP/1.1 404 Not Found\r\nLOCATION: http://192.168.1.1/x\r\n\r\n",
		"garbage",
		"",
	} {
		if loc, ok := parseSSDPResponse([]byte(bad)); ok {
			t.Errorf("parse %q: got %q", bad, loc)
		}
	}
}

func TestDiscoverMapAndExternalIP(t *testing.T) {
	f := newFakeIGD(t)
	gw := discoverFake(t, f)
	if !strings.HasSuffix(gw.controlURL, "/ctl/IPConn") || gw.serviceType != wanIP1 {
		t.Fatalf("gateway = %+v", gw)
	}
	ctx := context.Background()
	ip, err := gw.ExternalIP(ctx)
	if err != nil || ip != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("ExternalIP = %v, %v", ip, err)
	}
	internal := netip.MustParseAddrPort("127.0.0.1:41641")
	ext, got, err := gw.Map(ctx, internal, 30*time.Minute, "wgfwd")
	if err != nil || ext != 41641 || got != 30*time.Minute {
		t.Fatalf("Map = %d, %v, %v", ext, got, err)
	}
	m, _, _ := f.snapshot()
	if e := m[41641]; e.client != "127.0.0.1" || e.internal != 41641 || e.lease != 1800 || e.desc != "wgfwd" {
		t.Fatalf("mapping = %+v", e)
	}
	if err := gw.Unmap(ctx, 41641); err != nil {
		t.Fatalf("Unmap: %v", err)
	}
	if err := gw.Unmap(ctx, 41641); err != nil {
		t.Fatalf("Unmap of missing entry: %v", err)
	}
	if m, _, _ := f.snapshot(); len(m) != 0 {
		t.Fatalf("mappings left: %v", m)
	}
}

func TestPreferredServiceAndURLBase(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) {
		f.serviceType = "urn:schemas-upnp-org:service:WANPPPConnection:1"
		f.urlBase = f.srv.URL + "/"
		f.controlURL = "ctl/IPConn"
	})
	gw := discoverFake(t, f)
	if gw.controlURL != f.srv.URL+"/ctl/IPConn" || gw.serviceType != "urn:schemas-upnp-org:service:WANPPPConnection:1" {
		t.Fatalf("gateway = %+v", gw)
	}
	if _, err := gw.ExternalIP(context.Background()); err != nil {
		t.Fatalf("ExternalIP: %v", err)
	}
}

func TestControlURLOnOtherHostRejected(t *testing.T) {
	for _, mod := range []func(f *fakeIGD){
		func(f *fakeIGD) { f.urlBase = strings.Replace(f.srv.URL, "127.0.0.1", "127.0.0.2", 1) },
		func(f *fakeIGD) { f.controlURL = "http://127.0.0.2:80/ctl/IPConn" },
		func(f *fakeIGD) { f.controlURL = "https://127.0.0.1/ctl/IPConn" },
		func(f *fakeIGD) { f.controlURL = "" },
		func(f *fakeIGD) { f.serviceType = "urn:schemas-upnp-org:service:Other:1" },
	} {
		f := newFakeIGD(t)
		f.set(mod)
		allowLoopback(t)
		stubSearch(t, responder{src: loopback, location: f.location()})
		if gw, err := Discover(context.Background(), loopback); err == nil {
			t.Errorf("Discover accepted %+v", gw)
		}
	}
}

func TestMapConflict(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.conflict[41641] = true })
	gw := discoverFake(t, f)
	ext, got, err := gw.Map(context.Background(), netip.MustParseAddrPort("127.0.0.1:41641"), time.Hour, "wgfwd")
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	if ext == 41641 || ext < randPortLow || ext > randPortHigh || got != time.Hour {
		t.Fatalf("Map = %d, %v", ext, got)
	}
	if m, _, _ := f.snapshot(); m[ext].internal != 41641 {
		t.Fatalf("mapping = %+v", m)
	}
}

func TestMapGivesUpAfterConflicts(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.conflictAll = true })
	gw := discoverFake(t, f)
	_, _, err := gw.Map(context.Background(), netip.MustParseAddrPort("127.0.0.1:41641"), time.Hour, "wgfwd")
	var se *soapError
	if !errors.As(err, &se) || se.Code != 718 {
		t.Fatalf("Map: err = %v", err)
	}
	if _, adds, _ := f.snapshot(); adds != 1+portAttempts {
		t.Fatalf("adds = %d", adds)
	}
}

func TestMapPermanentFallback(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.permanentOnly = true })
	gw := discoverFake(t, f)
	ext, got, err := gw.Map(context.Background(), netip.MustParseAddrPort("127.0.0.1:41641"), 30*time.Minute, "wgfwd")
	if err != nil || ext != 41641 || got != 0 {
		t.Fatalf("Map = %d, %v, %v", ext, got, err)
	}
	if m, _, _ := f.snapshot(); m[41641].lease != 0 {
		t.Fatalf("mapping = %+v", m)
	}
}

func TestSOAPFault(t *testing.T) {
	f := newFakeIGD(t)
	gw := discoverFake(t, f)
	f.set(func(f *fakeIGD) { f.serviceType = "urn:schemas-upnp-org:service:WANIPConnection:9" })
	_, err := gw.ExternalIP(context.Background())
	var se *soapError
	if !errors.As(err, &se) || se.Code != 401 || se.Desc != "Invalid Action" {
		t.Fatalf("ExternalIP: err = %v", err)
	}
}

func TestMalformedResponses(t *testing.T) {
	big := "<?xml version=\"1.0\"?><root>" + strings.Repeat("x", maxBody) + "</root>"
	for name, body := range map[string]string{
		"truncated":   `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse`,
		"not xml":     "hello",
		"no response": `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body></s:Body></s:Envelope>`,
		"bad address": `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="x"><NewExternalIPAddress>nope</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`,
		"empty addr":  `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="x"><NewExternalIPAddress></NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`,
		"oversized":   big,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIGD(t)
			gw := discoverFake(t, f)
			f.set(func(f *fakeIGD) { f.controlBody = body })
			if ip, err := gw.ExternalIP(context.Background()); err == nil {
				t.Fatalf("ExternalIP = %v", ip)
			}
		})
	}
}

func TestMalformedDescription(t *testing.T) {
	big := `<?xml version="1.0"?><root><device><friendlyName>` + strings.Repeat("x", maxBody) + `</friendlyName></device></root>`
	for name, desc := range map[string]string{
		"truncated": `<?xml version="1.0"?><root><device><serviceList><service><serviceType>` + wanIP1,
		"not xml":   "{}",
		"oversized": big,
		"charset":   `<?xml version="1.0" encoding="EBCDIC"?><root/>`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIGD(t)
			f.set(func(f *fakeIGD) { f.description = desc })
			allowLoopback(t)
			stubSearch(t, responder{src: loopback, location: f.location()})
			if _, err := Discover(context.Background(), loopback); err == nil {
				t.Fatal("Discover accepted")
			}
		})
	}
}

func TestLatin1Description(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) {
		d := f.descriptionXML()
		d = strings.Replace(d, `<?xml version="1.0"?>`, `<?xml version="1.0" encoding="ISO-8859-1"?>`, 1)
		d = strings.Replace(d, "<specVersion>", "<friendlyName>Bo\xeete</friendlyName><specVersion>", 1)
		f.description = d
	})
	gw := discoverFake(t, f)
	if !strings.HasSuffix(gw.controlURL, "/ctl/IPConn") {
		t.Fatalf("gateway = %+v", gw)
	}
}

func TestNoRedirects(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.redirectDesc = true })
	allowLoopback(t)
	stubSearch(t, responder{src: loopback, location: f.location()})
	if _, err := Discover(context.Background(), loopback); err == nil {
		t.Fatal("Discover followed a redirect")
	}
}

func TestDiscoverNoResponders(t *testing.T) {
	allowLoopback(t)
	stubSearch(t)
	if _, err := Discover(context.Background(), loopback); !errors.Is(err, errNoGateway) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Discover(context.Background(), netip.MustParseAddr("8.8.8.8")); err == nil {
		t.Fatal("Discover from a public local address")
	}
}

func TestDialRefusesNonPrivate(t *testing.T) {
	c := newClient(netip.MustParseAddr("192.168.1.10"))
	_, err := c.Get("http://8.8.8.8/")
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v", err)
	}
}
