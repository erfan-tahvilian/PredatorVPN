// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Host is implemented by the mobile platform. Credentials never cross the WebView bridge.
type Host interface {
	Save(vault string) error
	Changed(state string)
	Protect(fd int32) bool
	DNSAddress() string
	Certificates() string
	BootstrapNodes() string
	// Resolve a provider-issued image CAPTCHA through the native Android UI.
	// Never attempt to synthesize an answer to a human verification challenge.
	SolveCaptcha(imageDataURI string) (string, error)
}
type object = map[string]any

func str(m object, k string) string { v, _ := m[k].(string); return v }
func num(m object, k string) float64 {
	switch v := m[k].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	}
	return 0
}
func yes(m object, k string) bool { v, _ := m[k].(bool); return v }
func obj(m object, k string) object {
	v, _ := m[k].(map[string]any)
	if v == nil {
		return object{}
	}
	return v
}
func list(m object, k string) []any {
	v, _ := m[k].([]any)
	if v == nil {
		return []any{}
	}
	return v
}
func copyObject(m object) object {
	b, _ := json.Marshal(m)
	var out object
	json.Unmarshal(b, &out)
	return out
}
func millis() int64 { return time.Now().UnixMilli() }
const defaultBootstrapSubscription = "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt"
const removedBootstrapSubscription = "https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/bootstrap/working-nodes.txt"
const removedBootstrapMirror = "https://cdn.jsdelivr.net/gh/erfan-tahvilian/PredatorVPN@main/docs/bootstrap/working-nodes.txt"

func migrateBootstrapSubscriptions(settings object) {
  values,hasList:=settings["bootstrapSubUrls"].([]any)
  if !hasList {
    legacy:=strings.TrimSpace(str(settings,"bootstrapSubUrl"))
    if legacy=="" || legacy==removedBootstrapSubscription || legacy==removedBootstrapMirror {
      values=[]any{defaultBootstrapSubscription}
    } else {
      values=[]any{legacy}
    }
  }
  selected:=make([]any,0,len(values))
  seen:=map[string]bool{}
  for _,value:=range values {
    url,ok:=value.(string)
    if !ok { selected=append(selected,value); continue }
    url=strings.TrimSpace(url)
    if url=="" || url==removedBootstrapSubscription || url==removedBootstrapMirror || seen[url] {continue}
    seen[url]=true
    selected=append(selected,url)
  }
  if len(values)>0 && len(selected)==0 {selected=[]any{defaultBootstrapSubscription}}
  settings["bootstrapSubUrls"]=selected
  settings["bootstrapSubUrl"]=""
  if len(selected)>0 {if first,ok:=selected[0].(string);ok{settings["bootstrapSubUrl"]=first}}
}

func validInterfaceLanguage(v any)bool{value,ok:=v.(string);return ok&&(value=="en"||value=="fa"||value=="ja")}
func defaults() object {
	return object{"lanAccess":true, "bypassDomains":[]any{}, "bypassCidrs":[]any{}, "automaticUpdates": true, "language":"en", "transport": "auto", "warpMode":"off", "ipPreference":"auto", "theme": "system", "accentColor": "orange", "proxyOnly": false, "bind": "127.0.0.1", "lanProxyPassword":"", "socksPort": 1080, "httpProxyEnabled":false, "httpProxyPort":1081, "mtu": 1500, "doh": "automatic", "customDns": "", "edge": "", "exitCheck": true, "excludedApps": []any{}, "upstream": object{"enabled": false, "type": "socks5", "host": "", "port": 1080, "username": "", "password": ""}, "serverId": "REC", "favoriteLocations": []any{}, "recentLocations": []any{}, "preferredCountries": []any{}, "subscriptionsEnabled":false, "accountRecoveryEnabled":false, "splitTunnelingEnabled":true, "splitMode":"exclude", "bootstrapSubUrl": defaultBootstrapSubscription, "bootstrapSubUrls": []any{defaultBootstrapSubscription}}
}

type Backend struct {
	mu                                               sync.Mutex
	saveMu                                           sync.Mutex
	accounts                                         []object
	activeAccountID                                  string
	accountPreferences, totalTraffic, sessionTraffic object
	lastUp, lastDown                                 int64
	action                                           sync.Mutex
	host                                             Host
	settings, auth, pending                          object
	client                                           *http.Client
	dialer                                           *net.Dialer
	roots                                            *x509.CertPool
	servers                                          []object
	logs                                             []object
	latencies                                        object
	connection                                       string
	platform                                         string
	started                                          int64
	exit, quota, health                              object
	lastError                                        string
	busy, pinging, systemDark                        bool
 checkingConnection bool
	pingingIDs                                       []string
	tunnel                                           *proxyTunnel
 warpBundle *warpBundle
 warpOwned *warpProcess
 warpStarting bool
	cancel                                           context.CancelFunc
	epoch                                            uint64
	pingCancel                                       context.CancelFunc
	pingEpoch                                        uint64
	updates                                          releaseUpdates
	authRefresh                                      sync.Mutex
	bootstrapMu                                      sync.Mutex
	fxaProxyNode                                    *bootstrapNode
}

func NewBackend(host Host, vault string) *Backend {
	b := &Backend{host: host, settings: defaults(), servers: []object{}, logs: []object{}, latencies: object{}, pingingIDs: []string{}, connection: "disconnected", platform: "android", systemDark: true}
	var saved object
	if json.Unmarshal([]byte(vault), &saved) == nil {
		if s := obj(saved, "settings"); len(s) > 0 {
            if str(s, "accentColor") == "" { s["accentColor"] = "orange" }
            if _,ok:=s["subscriptionsEnabled"];!ok{s["subscriptionsEnabled"]=false}
            if validate(s) == nil { b.settings = s }
        }
		b.servers = cachedServers(list(saved, "servers"))
		b.auth = obj(saved, "auth")
		if len(b.auth) == 0 {
			b.auth = nil
		}
	}
	b.restoreAccounts(saved)
	roots, _ := x509.SystemCertPool()
	if roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM([]byte(host.Certificates())) {
		b.logs = append(b.logs, object{"time": time.Now().UTC().Format(time.RFC3339), "level": "error", "message": "No CA certificates could be loaded from the device or bundle"})
	}
	b.roots = roots
	control := func(_, _ string, c syscall.RawConn) error {
		var failed bool
		err := c.Control(func(fd uintptr) { failed = !host.Protect(int32(fd)) })
		if err != nil {
			return err
		}
		if failed {
			return errors.New("Cannot protect the network socket")
		}
		return nil
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		ip := host.DNSAddress()
		if net.ParseIP(strings.Split(ip, "%")[0]) == nil {
			return nil, errors.New("Network DNS is unavailable")
		}
		return (&net.Dialer{Timeout: 10 * time.Second, Control: control}).DialContext(ctx, network, net.JoinHostPort(ip, "53"))
	}}
	b.dialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: control, Resolver: resolver}
	jar, _ := cookiejar.New(nil)
	b.client = &http.Client{Timeout: 30 * time.Second, Jar: jar, Transport: &http.Transport{DialContext: b.dialProvider, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 8*time.Second, ResponseHeaderTimeout: 12*time.Second, ForceAttemptHTTP2: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return b
}
func (b *Backend) snapshotLocked() object {
	s := copyObject(b.settings)
	u := obj(s, "upstream")
	u["hasPassword"] = str(u, "password") != ""
	u["password"] = ""
	s["hasLanProxyPassword"]=str(s,"lanProxyPassword")!=""
	s["lanProxyPassword"]=""
	var active,udp any
	b.observeTrafficLocked()
	up, down := int64(num(b.sessionTraffic, "up")), int64(num(b.sessionTraffic, "down"))
	if b.tunnel != nil {
		if b.connection == "connected" {
			active = b.tunnel.server
 udp=b.tunnel.udpStats.snapshot()
		}

	}
	var email string
	if b.auth != nil {
		email = str(b.auth, "email")
	}
	return object{"accounts": b.publicAccountsLocked(), "activeAccountId": b.activeAccountID, "accountPreferences": copyObject(b.accountPreferences), "totalTraffic": copyObject(b.totalTraffic), "sessionDuration": num(b.sessionTraffic, "duration"), "protocol": b.protocolLocked(), "warpAvailable": b.warpBundle!=nil, "warpActive": b.connection=="connected"&&b.tunnel!=nil&&b.tunnel.warpProcess!=nil&&b.tunnel.warpProcess.ready.Load(), "version": appVersion, "platform": b.platform, "settings": s, "signedIn": b.auth != nil, "email": email, "servers": b.servers, "logs": b.logs, "latencies": b.latencies, "pinging": b.pinging, "pingingIds": b.pingingIDs, "activeServer": active, "health": copyObject(b.health), "udp":udp, "connection": b.connection, "startedAt": b.started, "exit": b.exit, "quota": b.quota, "lastError": b.lastError, "up": up, "down": down, "busy": b.busy, "systemDark": b.systemDark}
}
func (b *Backend) Snapshot() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, _ := json.Marshal(b.snapshotLocked())
	return string(data)
}
func (b *Backend) emit() {
	if b.host != nil {
		b.host.Changed(b.Snapshot())
	}
}
func (b *Backend) SetDark(dark bool) { b.mu.Lock(); b.systemDark = dark; b.mu.Unlock(); b.emit() }
func (b *Backend) log(level, message string) {
	b.mu.Lock()
	b.logs = append(b.logs, object{"time": time.Now().UTC().Format(time.RFC3339), "level": level, "message": message})
	if len(b.logs) > 1000 {
		b.logs = b.logs[len(b.logs)-1000:]
	}
	b.mu.Unlock()
	b.emit()
}
func (b *Backend) save() error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	v, _ := json.Marshal(object{"schema": 2, "settings": b.settings, "accounts": b.accounts, "activeAccountId": b.activeAccountID, "accountPreferences": b.accountPreferences, "totalTraffic": b.totalTraffic, "sessionTraffic": b.sessionTraffic, "servers": b.servers})
	b.mu.Unlock()
	return b.host.Save(string(v))
}
func (b *Backend) setAuth(auth object) error { return b.addAccount(auth) }
func validate(s object) error {
 if _,ok:=s["warpMode"];!ok{s["warpMode"]="off"}
 if str(s,"warpMode")!="auto"&&str(s,"warpMode")!="off"{return errors.New("Invalid WARP preference")}
 delete(s,"warpBackupEnabled");delete(s,"warpBackupPort")
	if _,ok:=s["splitMode"];!ok{s["splitMode"]="exclude"}
	if str(s,"splitMode")!="include"&&str(s,"splitMode")!="exclude"{return errors.New("Invalid VPN routing mode")}
	if _,ok:=s["httpProxyEnabled"];!ok{s["httpProxyEnabled"]=false}
	if _,ok:=s["httpProxyPort"];!ok{s["httpProxyPort"]=1081}
	if _,ok:=s["httpProxyEnabled"].(bool);!ok{return errors.New("Invalid HTTP proxy setting")}
	p:=num(s,"httpProxyPort");if p<1||p>65535||p!=float64(int(p))||yes(s,"httpProxyEnabled")&&p==num(s,"socksPort"){return errors.New("HTTP proxy needs a valid port different from SOCKS5")}
	if _,ok:=s["lanProxyPassword"];!ok{s["lanProxyPassword"]=""}
	if password,ok:=s["lanProxyPassword"].(string);!ok||!validLANPassword(password){return errors.New("LAN proxy password must be 12 to 255 UTF-8 bytes with no control characters")}
	if err:=normalizeRoutingPreferences(s);err!=nil{return err}
	if _, ok := s["automaticUpdates"]; !ok { s["automaticUpdates"] = true }
	if _, ok := s["automaticUpdates"].(bool); !ok { return errors.New("Invalid update preference") }
 if _,ok:=s["language"];!ok{s["language"]="en"};if !validInterfaceLanguage(s["language"]){return errors.New("Invalid interface language")}
	normalizeLocationPreferences(s)
    migrateBootstrapSubscriptions(s)
	if str(s, "transport") == "" {
		s["transport"] = "auto"
	}
	switch str(s, "transport") {
	case "auto", "h2", "h3", "h1":
	default:
		return errors.New("Invalid connection protocol")
	}
	if _, ok := s["mtu"]; !ok { s["mtu"] = 1500 }
	mtu := num(s, "mtu")
	if mtu < 1280 || mtu > 1500 || mtu != float64(int(mtu)) { return errors.New("MTU must be an integer between 1280 and 1500 bytes") }
	s["exitCheck"] = true // Exit verification cannot be disabled by saved preferences.
	switch str(s, "theme") {
	case "dark", "light", "system":
	default:
		return errors.New("Choose a valid theme")
	}
	switch str(s,"accentColor") {
  case "orange","gold","blue","teal","emerald","red","purple","pink","indigo","cyan":
  default:
    return errors.New("Choose a valid accent color")
  }
  if str(s, "bind") != "127.0.0.1" && str(s, "bind") != "0.0.0.0" {
		return errors.New("Invalid bind address")
	}
	for _, p := range []float64{num(s, "socksPort"), num(obj(s, "upstream"), "port")} {
		if p < 1 || p > 65535 || p != float64(int(p)) {
			return errors.New("Invalid port")
		}
	}
	if ip := str(s, "customDns"); ip != "" && net.ParseIP(ip) == nil {
		return errors.New("Custom DNS must be an IP address")
	}
	switch str(s, "doh") {
	case "automatic", "cloudflare", "google", "quad9", "off":
	default:
		return errors.New("Invalid DNS provider")
	}
	for _, key := range []string{"proxyOnly", "exitCheck"} {
		if _, ok := s[key].(bool); !ok {
			return errors.New("Invalid setting")
		}
	}
	for _, p := range list(s, "excludedApps") {
		v, ok := p.(string)
		if !ok || !packageName.MatchString(v) {
			return errors.New("Choose Android package names such as com.android.chrome")
		}
	}
	if len(list(s, "excludedApps")) > 100 {
		return errors.New("Too many excluded apps")
	}
	u := obj(s, "upstream")
	if str(u, "type") != "socks5" && str(u, "type") != "http" {
		return errors.New("Invalid upstream proxy type")
	}
	for _, key := range []string{"host", "username", "password"} {
		if _, ok := u[key].(string); !ok {
			return errors.New("Invalid upstream settings")
		}
	}
	for _, host := range []string{str(s, "edge"), str(u, "host")} {
		if host != "" && net.ParseIP(host) == nil && !hostName.MatchString(host) {
			return errors.New("Invalid hostname")
		}
	}
	if yes(u, "enabled") && str(u, "host") == "" {
		return errors.New("Enter an upstream hostname")
	}
	if str(s, "serverId") == "" || len(str(s, "serverId")) > 512 {
		return errors.New("Invalid location")
	}
	if _,ok:=s["subscriptionsEnabled"];!ok{s["subscriptionsEnabled"]=false}
	if _,ok:=s["subscriptionsEnabled"].(bool);!ok{return errors.New("Invalid subscription setting")}
	if _,ok:=s["splitTunnelingEnabled"];!ok{s["splitTunnelingEnabled"]=true}
	if _,ok:=s["splitTunnelingEnabled"].(bool);!ok{return errors.New("Invalid split tunneling setting")}
	if _,ok:=s["accountRecoveryEnabled"];!ok{s["accountRecoveryEnabled"]=false}
	if _,ok:=s["accountRecoveryEnabled"].(bool);!ok{return errors.New("Invalid account recovery setting")}
	return nil
}
func envelope(data any, err error) string {
	out := object{"ok": err == nil, "data": data}
	if err != nil {
		out["error"] = err.Error()
	}
	v, _ := json.Marshal(out)
	return string(v)
}
func (b *Backend) Call(channel, argsJSON string) string {
	var args []any
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		return envelope(nil, errors.New("Invalid request"))
	}
	if channel == "state" {
		return "{\"ok\":true,\"data\":" + b.Snapshot() + "}"
	}
	// Native service only; intentionally absent from the WebView allowlist.
 if channel=="networkChanged"{if len(args)!=1{return envelope(nil,errors.New("Invalid network event"))};online,ok:=args[0].(bool);if !ok{return envelope(nil,errors.New("Invalid network event"))};b.networkChanged(online);return envelope(nil,nil)}
	if channel == "cancel" || channel == "disconnect" {
		b.Disconnect()
		return envelope(nil, nil)
	}
	// Public catalog refresh does not mutate authentication and must not block
	// local account selection behind a slow network request.
	if channel == "exit" {
 result,err:=b.manualConnectionCheck(func(ctx context.Context,t *proxyTunnel)(object,error){return t.exit(ctx,expectedLocationCountry(t.server))});return envelope(result,err)
 }
	if channel == "servers" {
		result, err := b.refreshServers(context.Background())
		return envelope(result, err)
	}
	if channel == "account" {
		result, err := b.refreshProfile(context.Background())
		return envelope(result, err)
	}
	if channel == "checkUpdates" || channel == "updateURL" {
		arch := ""
		force := false
		if len(args) > 0 {
			arch, _ = args[0].(string)
		}
		if len(args) > 1 {
			force, _ = args[1].(bool)
		}
		result, err := b.checkUpdates(context.Background(), arch, force)
		if err == nil && channel == "updateURL" {
			if !yes(result, "available") {
				err = errors.New("No newer update is available")
			} else {
				return envelope(result["url"], nil)
			}
		}
		return envelope(result, err)
	}
	if channel == "testSubscriptions" {
		result, err := b.testSubscriptionConnectivity(context.Background())
		return envelope(result, err)
	}
	if channel == "cancelPing" { b.stopPings(); return envelope(nil,nil) }
	if channel == "ping" {
		id := ""
		if len(args) > 0 {
			id, _ = args[0].(string)
		}
		return envelope(nil, b.ping(context.Background(), id))
	}
	if channel == "selectAccount" || channel == "logout" || channel == "removeAccount" || channel == "settings" {
		b.stopPings()
	}
	b.action.Lock()
	defer b.action.Unlock()
	arg := func(i int) any {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	text := func(i int) string { s, _ := arg(i).(string); return s }
	var result any
	var err error
	ctx := context.Background()
	switch channel {
	// File picker passes encrypted bytes internally; these channels are not exposed to WebView.
	case "nativeBackupExport":
		include,ok:=arg(1).(bool);if !ok {err=errors.New("Invalid backup request");break};result,err=b.exportPortableBackup(text(0),include,text(2))
	case "nativeBackupPreview","nativeBackupRestore":
		result,err=b.restorePortableBackup(text(0),text(1),channel=="nativeBackupRestore")
	case "servers":
		result, err = b.refreshServers(ctx)
	case "login":
		v, _ := arg(0).(map[string]any)
		result, err = b.login(ctx, str(v, "email"), str(v, "password"))
	case "verify":
		result, err = b.verify(ctx, text(0))
	case "logout":
        b.resetAccountProxy()
		b.Disconnect()
		b.pending = nil
		err = b.setAuth(nil)
	case "cancelAccountLogin":
		b.pending = nil
        b.resetAccountProxy()
	case "accountPreferences":
 b.mu.Lock();old:=b.accountPreferences;next,e:=updateAccountPreferences(old,arg(0));if e==nil{b.accountPreferences=next};b.mu.Unlock()
 if e!=nil{err=e;break};err=b.save();if err!=nil{b.mu.Lock();b.accountPreferences=old;b.mu.Unlock()}

	case "selectAccount":
		b.resetAccountProxy()
		b.mu.Lock()
		b.busy = true
		b.mu.Unlock()
		b.emit()
		err = b.selectAccount(ctx, text(0))
		b.mu.Lock()
		b.busy = false
		b.mu.Unlock()
	case "removeAccount":
		b.resetAccountProxy()
		err = b.removeAccount(text(0))
	case "settings":
		s, _ := arg(0).(map[string]any)
		b.mu.Lock()
		old := b.settings
		connected := b.connection != "disconnected"
		b.mu.Unlock()
		if connected {
			err = errors.New("Disconnect before changing settings")
			break
		}
		u := obj(s, "upstream")
		if !yes(s, "clearUpstreamPassword") && str(u, "password") == "" {
			u["password"] = str(obj(old, "upstream"), "password")
		}
		delete(s, "clearUpstreamPassword")
		delete(s,"hasLanProxyPassword")
		s["lanProxyPassword"]=str(old,"lanProxyPassword")
		if err = validate(s); err == nil {
			b.mu.Lock()
			for _, key := range []string{"favoriteLocations","recentLocations","preferredCountries","automaticUpdates","locationSort","language"} { s[key] = b.settings[key] }
			b.settings = s
			// Settings may change consent or proxy sources: discard any cached route.
			b.fxaProxyNode = nil
			if str(old, "transport") != str(s, "transport") {
				b.latencies = object{}
			}
			b.mu.Unlock()
			err = b.save()
			if err != nil {
				b.mu.Lock()
				b.settings = old
				b.mu.Unlock()
			}
		}
	case "appPreference":
		value:=arg(1);key:=text(0);_,boolOK:=value.(bool)
 if !(key=="automaticUpdates"&&boolOK||key=="language"&&validInterfaceLanguage(value)){err=errors.New("Invalid application preference");break}
		b.mu.Lock()
		previous:=b.settings
		next:=copyObject(previous)
		next[key]=value
		b.settings=next
		b.mu.Unlock()
		if err=b.save();err!=nil { b.mu.Lock();b.settings=previous;b.mu.Unlock() }
	case "quickTransport":
 value:=text(0);if value!="auto"&&value!="h2"&&value!="h3"{err=errors.New("Invalid transport");break}
 b.mu.Lock();if b.connection!="disconnected"||b.busy||b.pingCancel!=nil{b.mu.Unlock();err=errors.New("Disconnect and wait for current operations before changing transport");break};previous:=b.settings;next:=copyObject(previous);next["transport"]=value;b.settings=next;b.mu.Unlock()
 if err=b.save();err!=nil{b.mu.Lock();b.settings=previous;b.mu.Unlock()}else if str(previous,"transport")!=value{b.mu.Lock();b.latencies=map[string]any{};b.mu.Unlock()}
	case "testUpstream":
		result,err=b.testUpstreamProxy()
	case "setLanProxyPassword":
		password,ok:=arg(0).(string)
		if !ok||!validLANPassword(password){err=errors.New("LAN proxy password must be 12 to 255 UTF-8 bytes with no control characters");break}
		b.mu.Lock()
		if b.connection!="disconnected"||b.busy||b.pingCancel!=nil{err=errors.New("Disconnect before changing LAN proxy credentials");b.mu.Unlock();break}
		previous:=b.settings
		next:=copyObject(previous);next["lanProxyPassword"]=password;b.settings=next;b.mu.Unlock()
		if err=b.save();err!=nil{b.mu.Lock();b.settings=previous;b.mu.Unlock()}
	case "connectionMode":
		b.mu.Lock()
		if b.connection!="disconnected" || b.busy || b.pingCancel!=nil { err=errors.New("Disconnect and wait for current operations before changing connection mode"); b.mu.Unlock(); break }
		previous:=b.settings
		next:=copyObject(previous)
		mode:=text(0)
		switch mode {
		case "all": next["proxyOnly"]=false; next["splitTunnelingEnabled"]=false
		case "selected": next["proxyOnly"]=false; next["splitTunnelingEnabled"]=true; next["splitMode"]="include"
		case "exclude": next["proxyOnly"]=false; next["splitTunnelingEnabled"]=true; next["splitMode"]="exclude"
		case "proxy": next["proxyOnly"]=true
		default: err=errors.New("Unknown connection mode")
		}
		if err==nil { err=validate(next) }; if err==nil { b.settings=next }
		b.mu.Unlock()
		if err==nil { if err=b.save();err!=nil { b.mu.Lock();b.settings=previous;b.mu.Unlock() } }
	case "splitApps":
		b.mu.Lock()
		if b.connection != "disconnected" || b.busy { err = errors.New("Disconnect before importing apps") } else {
			previous := b.settings
			next := copyObject(previous)
			values, ok := arg(0).([]any)
			if !ok || len(values)>100 { err = errors.New("Invalid app list") } else {
				apps := []any{}
				seen := map[string]bool{}
				for _, v := range values { name, ok := v.(string); if !ok || len(name)>255 || !packageName.MatchString(name) { err = errors.New("Invalid Android package name"); break }; if !seen[name] { apps=append(apps,name);seen[name]=true } }
				if err==nil && yes(next,"splitTunnelingEnabled") && str(next,"splitMode")=="include" && len(apps)==0 { err=errors.New("Select at least one app in selected-app mode") }
				if err==nil { next["excludedApps"]=apps; b.settings=next; result=apps }
			}
			b.mu.Unlock()
			if err==nil { if err=b.save();err!=nil { b.mu.Lock();b.settings=previous;b.mu.Unlock() } }
			break
		}
		b.mu.Unlock()
	case "locationPreferences":
		b.mu.Lock()
		if text(0) == "countries" && b.connection != "disconnected" { err = errors.New("Disconnect before changing preferred countries") } else {
			previous := b.settings
			next := copyObject(previous)
			err = changeLocationPreferences(next,b.servers,text(0),arg(1))
			if err == nil { b.settings = next }
			b.mu.Unlock()
			if err == nil { if err = b.save(); err != nil { b.mu.Lock(); b.settings = previous; b.mu.Unlock() } }
			break
		}
		b.mu.Unlock()
	case "locationSort":
		mode := text(0)
		if mode != "ping-asc" && mode != "ping-desc" && mode != "name-asc" && mode != "name-desc" {
			err = errors.New("Invalid location order")
			break
		}
		b.mu.Lock()
		old := b.settings["locationSort"]
		b.settings["locationSort"] = mode
		b.mu.Unlock()
		err = b.save()
		if err != nil {
			b.mu.Lock()
			b.settings["locationSort"] = old
			b.mu.Unlock()
		}
	case "theme":
		theme := text(0)
		if theme != "light" && theme != "dark" && theme != "system" {
			err = errors.New("Invalid theme")
			break
		}
		b.mu.Lock()
		b.settings["theme"] = theme
		b.mu.Unlock()
		err = b.save()
	case "accentColor":
        color := text(0)
        switch color { case "orange","gold","blue","teal","emerald","red","purple","pink","indigo","cyan":
          default: err=errors.New("Invalid accent color") }
        if err == nil {
          b.mu.Lock()
          previous := b.settings["accentColor"]
          b.settings["accentColor"] = color
          b.mu.Unlock()
          if err = b.save();err != nil {b.mu.Lock();b.settings["accentColor"]=previous;b.mu.Unlock()}
        }
	case "select":
		b.mu.Lock()
		if b.connection != "disconnected" {
			err = errors.New("Disconnect before choosing a location")
		} else {
			found := text(0) == "REC"
			for _, s := range b.servers {
				if str(s, "id") == text(0) {
					found = true
				}
			}
			if !found {
				err = errors.New("Unknown location")
			} else {
				b.settings["serverId"] = text(0)
			}
		}
		b.mu.Unlock()
		if err == nil {
			err = b.save()
		}
	case "ping":
		err = b.ping(ctx, text(0))
	case "connect":
		err = b.connect()
		result = b.EngineConfig()
	case "clearLogs":
		b.mu.Lock()
		b.logs = []object{}
		b.mu.Unlock()
	default:
		err = errors.New("Unknown action")
	}
	b.emit()
	return envelope(result, err)
}
func (b *Backend) connect() error { return b.connectAttempt(nil) }

// Native service only: return the generation allocated by this exact
// attempt, not a later snapshot that might belong to another connection.
func (b *Backend) ConnectNative() (int64,error) {
 b.action.Lock()
 defer b.action.Unlock()
 var epoch uint64
 if err:=b.connectAttempt(&epoch);err!=nil{return 0,err}
 if !b.NativeAttemptCurrent(int64(epoch)){return 0,context.Canceled}
 return int64(epoch),nil
}
func (b *Backend) NativeAttemptCurrent(epoch int64) bool {
 b.mu.Lock();defer b.mu.Unlock()
 return epoch>0&&b.epoch==uint64(epoch)&&b.tunnel!=nil&&b.tunnel.ctx.Err()==nil&&(b.connection=="connecting"||b.connection=="connected")
}
func (b *Backend) ReadyNative(epoch int64) bool {
 if epoch<=0{return false}
 expected:=uint64(epoch)
 return b.readyAt(&expected)
}
func (b *Backend) FailedNative(epoch int64,message string) {
 if epoch<=0{return}
 expected:=uint64(epoch);b.stopAt(nil,&expected,message)
}
func (b *Backend) connectAttempt(allocated *uint64) (err error) {
	b.stopPings()
	b.mu.Lock()
	if b.connection != "disconnected" {
		b.mu.Unlock()
		return errors.New("A connection is already active")
	}
	if b.warpStarting {b.mu.Unlock();return errors.New("Previous WARP startup requires cleanup")}
	if b.warpOwned!=nil {
		select{case <-b.warpOwned.done:b.warpOwned=nil;default:b.mu.Unlock();return errors.New("Previous WARP process requires cleanup")}
	}
	b.epoch++
	epoch := b.epoch
	if allocated!=nil{*allocated=epoch}
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.connection = "connecting"
 b.health=nil
	b.busy = true
	b.lastError = ""
	s := copyObject(b.settings)
	b.mu.Unlock()
	b.emit()
	b.log("info", "Connection attempt started")
	complete := false
	defer func() {
  // Native admission owns this generation even when connection preparation
  // fails before Java receives its token. Preserve the error only for it.
  if allocated!=nil && err!=nil && !complete {
   b.stopAt(nil,&epoch,err.Error())
   return
  }
  b.finishConnect(epoch,complete)
 }()
	if err:=requireLANPassword(s);err!=nil{return err}
	if !yes(s, "proxyOnly") && yes(s, "splitTunnelingEnabled") && str(s, "splitMode") == "include" && len(list(s, "excludedApps")) == 0 {
		return errors.New("No apps selected. Choose at least one app in Settings > Split tunneling before connecting.")
	}
	if b.auth == nil {
		return errors.New("Sign in to your service account first")
	}
	b.mu.Lock()
	servers := append([]object{}, b.servers...)
	b.mu.Unlock()
	if len(servers) == 0 {
		var err error
		servers, err = b.refreshServers(ctx)
		if err != nil {
			if ctx.Err()==nil { b.log("warn","Connection stage: location catalog unavailable") }
			return err
		}
	}
	token, headers, err := b.prepareAccount(ctx, "")
	if err != nil {
		if ctx.Err()==nil { b.log("warn","Connection stage: account preparation failed") }
		return err
	}
	b.mu.Lock()
	b.quota = object{"limit": headers.Get("x-quota-limit"), "remaining": headers.Get("x-quota-remaining"), "reset": headers.Get("x-quota-reset")}
	b.mu.Unlock()
	b.mu.Lock()
	latencies := copyObject(b.latencies)
	b.mu.Unlock()
	servers = orderedLocationCandidates(servers,s,latencies,millis())
	if len(servers)==0 && str(s,"serverId")=="REC" && len(list(s,"preferredCountries"))>0 { return errors.New("No preferred country is available. Update preferred countries or choose a location manually") }

	runCandidates:=func(settings object,limit int,warp *warpProcess)([]error,bool){
		failures:=[]error{}
		for i,server:=range servers {
			if ctx.Err()!=nil||i>=limit{break}
			t:=newProviderUDPTunnel(b,settings,server,token,ctx)
			if err=t.start();err!=nil{
				if ctx.Err()==nil{b.log("warn","Connection stage: tunnel startup failed")}
				t.close();failures=append(failures,err);if warp!=nil&&!warpNetworkFailure(err){return failures,false};continue
			}
			exit,e:=t.exit(ctx,expectedLocationCountry(server))
			if e!=nil{
				err=e;if ctx.Err()==nil{b.log("warn","Connection stage: tunnel HTTPS verification failed")}
				t.close();failures=append(failures,e);if warp!=nil&&!warpNetworkFailure(e){return failures,false};continue
			}
			if warp!=nil&&!warp.ready.Load(){t.close();err=errors.New("Bundled WARP lost readiness");return append(failures,err),false}
			if yes(settings,"httpProxyEnabled"){
				local,proxyErr:=startLocalHTTPProxy(t.ctx,int(num(settings,"httpProxyPort")),t.open)
				if proxyErr!=nil{t.close();err=proxyErr;return append(failures,err),false}
				if !t.track(local){t.close();err=context.Canceled;return append(failures,err),false}
			}
			b.mu.Lock()
			if b.epoch!=epoch||ctx.Err()!=nil{b.mu.Unlock();t.close();err=context.Canceled;return append(failures,err),false}
			if warp!=nil{
				if !warp.ready.Load(){b.mu.Unlock();t.close();err=errors.New("Bundled WARP lost readiness");return append(failures,err),false}
				t.warpProcess=warp
			}
			b.tunnel=t;b.exit=exit;b.mu.Unlock()
			complete=true
			b.log("info",strings.ToUpper(t.protocolName())+" tunnel ready")
			if warp!=nil{
				go func(){
					select{case <-t.ctx.Done():return;case <-warp.lost:}
					if t.ctx.Err()==nil{b.failTunnel(t,"Bundled WARP lost its tunnel")}
				}()
			}
			if yes(settings,"proxyOnly"){b.readyAt(&epoch)}
			return failures,true
		}
		return failures,false
	}
	failures,connected:=runCandidates(s,5,nil)
	if connected{return nil}
	if mayTryBundledWarp(s,failures,ctx){
		warp,warpErr:=b.beginBundledWarp(ctx,epoch)
		if warpErr==nil&&warp!=nil{
			b.log("info","Trying bundled WARP after a network-path failure")
			if _,connected=runCandidates(warpSettings(s,warp),2,warp);connected{return nil}
		}else if warpErr!=nil{err=warpErr}
	}
	if ctx.Err()!=nil { return ctx.Err() }
	b.log("warn","Connection stage: no verified tunnel")
	if err == nil {
		err = errors.New("No location could be reached")
	}
	return err
}

// Complete only the generation that started this attempt. Direct native
// cancellation can advance epoch while a provider call is still unwinding.
func (b *Backend) finishConnect(epoch uint64, complete bool) {
 if !complete {
  b.stopAt(nil, &epoch, "")
  return
 }
 b.mu.Lock()
 if b.epoch!=epoch { b.mu.Unlock(); return }
 b.busy=false
 b.mu.Unlock()
 b.emit()
}

// Ready is called only after the platform VPN engine has started.
func (b *Backend) Ready() { b.readyAt(nil) }
func (b *Backend) readyAt(expected *uint64) bool {
 b.mu.Lock()
 if expected!=nil&&b.epoch!=*expected {b.mu.Unlock();return false}
 if expected!=nil&&b.tunnel!=nil&&b.connection=="connected"&&b.tunnel.ctx.Err()==nil {b.mu.Unlock();return true}
 if b.tunnel == nil || b.tunnel.ctx.Err()!=nil || (b.tunnel.warpProcess!=nil&&!b.tunnel.warpProcess.ready.Load()) || b.connection != "connecting" {
  b.mu.Unlock()
  return false
 }
	t := b.tunnel
	b.connection = "connected"
 b.health=object{"state":"unknown","checkedAt":nil}
 if str(b.exit,"ip")!=""{b.health=object{"state":"verified","checkedAt":millis()}}
	recordRecentLocation(b.settings,t.server)
	b.started = millis()
	b.sessionTraffic = object{"up": 0, "down": 0, "duration": 0}
	b.lastUp = 0
	b.lastDown = 0
	b.mu.Unlock()
	if err := b.save(); err != nil { b.log("warn","Recent locations could not be saved") }
	b.log("info", "Connected · Predator VPN is active")
	go b.checkpointTraffic(t)
	go b.renew(t)
	go t.monitor()
	go b.refreshAddresses(t)
	return true
}
func (b *Backend) renew(t *proxyTunnel) {
 timer:=time.NewTimer(time.Minute);defer timer.Stop()
 failures:=0
 for{
  select{case <-t.ctx.Done():return;case <-timer.C:}
  b.action.Lock()
  b.mu.Lock()
  active:=b.connection=="connected"&&b.tunnel==t&&t.ctx.Err()==nil
  id:=b.activeAccountID
  b.mu.Unlock()
  if !active{b.action.Unlock();return}
  if t.expiry.Load()>time.Now().Unix()+120{b.action.Unlock();failures=0;timer.Reset(time.Minute);continue}
  token,headers,err:=b.pass(context.WithValue(t.ctx,accountContextKey{},id))
  b.mu.Lock();active=b.connection=="connected"&&b.tunnel==t&&b.activeAccountID==id&&t.ctx.Err()==nil;b.mu.Unlock()
  if !active{b.action.Unlock();return}
  if err==nil&&token!=""{t.setToken(token);b.recordQuota(id,quotaHeaders(headers))}
  b.action.Unlock()
  if quotaEmpty(quotaHeaders(headers)){go b.rejectedAccount(t,429,headers,id);timer.Reset(time.Minute);continue}
  if err!=nil||token==""{
   failures++
   if failures==1{b.log("warn","Proxy pass renewal temporarily unavailable. Keeping existing VPN routes while retrying.")}
   timer.Reset(renewalRetryDelay(failures));continue
  }
  failures=0
  b.log("info","Proxy pass renewed")
  timer.Reset(time.Minute)
 }
}
func (b *Backend) Failed(message string) {
	b.stop(nil, message)
}
func (b *Backend) Disconnect() {
	b.stop(nil, "")
}
func (b *Backend) failTunnel(t *proxyTunnel, message string) {
	b.stop(t, message)
}
func (b *Backend) stop(expected *proxyTunnel, message string) {
 b.stopAt(expected,nil,message)
}
func (b *Backend) stopAt(expected *proxyTunnel, epoch *uint64, message string) {
	b.mu.Lock()
	if (epoch!=nil && b.epoch!=*epoch)||(expected != nil && b.tunnel != expected) {
		b.mu.Unlock()
		return
	}
	if message != "" {
		b.lastError = message
	}
	cancelledAttempt:=epoch==nil&&expected==nil&&message==""&&b.connection=="connecting"
	b.observeTrafficLocked()
	b.epoch++
	cancel := b.cancel
	b.cancel = nil
	t := b.tunnel
	ownedWarp:=b.warpOwned
	b.tunnel = nil
	b.connection = "disconnected"
 b.health=nil
	b.started = 0
	b.exit = nil
	b.busy = false
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cancelledAttempt { b.log("info","Connection attempt cancelled") }
	if t != nil {t.close()}
	if ownedWarp!=nil {
		if closeErr:=ownedWarp.Close();closeErr!=nil{b.log("warn","Bundled WARP shutdown unconfirmed")}
	}
	if t != nil {
		b.log("info", "Disconnected · Device routes restored")
	}
	if err := b.save(); err != nil {
		b.log("error", "Could not save session traffic")
	}
	if message != "" {
		b.log("error", message)
	}
	b.emit()
}
func (b *Backend) EngineConfig() string {
	b.mu.Lock()
	s := copyObject(b.settings)
	generalUDPCandidate := b.tunnel != nil && b.tunnel.ctx.Err()==nil && b.tunnel.udpFlowOpener != nil
	b.mu.Unlock()
	providers := map[string]string{"cloudflare": "cloudflare-dns.com", "google": "dns.google", "quad9": "dns.quad9.net"}
	dns := object{"tag": "private", "type": "https", "server": providers[str(s, "doh")], "path": "/dns-query", "detour": "fox"}
	if str(s, "doh") == "automatic" {
		dns = object{"tag": "private", "type": "udp", "server": "1.1.1.1", "detour": "fox"}
	}
	if str(s, "customDns") != "" {
		dns = object{"tag": "private", "type": "tcp", "server": str(s, "customDns"), "detour": "fox"}
	} else if str(s, "doh") == "off" {
		dns = object{"tag": "private", "type": "udp", "server": b.host.DNSAddress(), "detour": "direct"}
	}
	c := object{"log": object{"level": "warn"}, "dns": object{"servers": []any{dns}, "final": "private", "disable_cache":false, "disable_expire":false, "cache_capacity":4096, "strategy": mobileDNSStrategy(s)}, "inbounds": []any{object{"type": "tun", "tag": "tun", "address": []string{"172.29.0.1/30", "fdfe:dcba:9876::1/126"}, "mtu": func() int { if n := int(num(s, "mtu")); n >= 1280 && n <= 1500 { return n }; return 1500 }(), "auto_route": true, "stack": "mixed", "include_package": func() any { if yes(s,"splitTunnelingEnabled") && str(s,"splitMode")=="include" {return s["excludedApps"]}; return []any{} }(), "exclude_package": func() any { if yes(s,"splitTunnelingEnabled") && str(s,"splitMode")!="include" {return s["excludedApps"]}; return []any{} }()}}, "outbounds": []any{object{"type": "socks", "tag": "fox", "server": "127.0.0.1", "server_port": s["socksPort"], "version": "5"}, object{"type": "direct", "tag": "direct"}}, "route": object{"auto_detect_interface": true, "final": "fox", "rules": mobileRouteRulesWithUDP(s,generalUDPCandidate)}}
	v, _ := json.Marshal(c)
	return string(v)
}
func (b *Backend) stopPings() {
	b.mu.Lock()
	cancel := b.pingCancel
	b.pingCancel = nil
	b.pingEpoch++
	b.pinging = false
	b.pingingIDs = []string{}
	b.mu.Unlock()
	if cancel != nil {
		cancel()
		b.emit()
	}
}
func (b *Backend) ping(ctx context.Context, id string) error {
	b.mu.Lock()
	if b.pingCancel != nil {
		b.mu.Unlock()
		return errors.New("A location check is already running")
	}
	if b.connection == "connecting" {
		b.mu.Unlock()
		return errors.New("Wait for the connection to finish before checking locations")
	}
	accountID := b.activeAccountID
	ctx, cancel := context.WithCancel(context.WithValue(ctx, accountContextKey{}, accountID))
	b.pingCancel = cancel
	b.pingEpoch++
	epoch := b.pingEpoch
	settings := copyObject(b.settings)
	servers := append([]object{}, b.servers...)
	if id == "" {
		b.latencies = object{}
		b.pinging = true
	} else {
		delete(b.latencies, id)
		b.pingingIDs = []string{id}
	}
	b.mu.Unlock()
	b.emit()
	defer func() {
		cancel()
		b.mu.Lock()
		if b.pingEpoch == epoch {
			b.pingCancel = nil
			b.pinging = false
			b.pingingIDs = []string{}
		}
		b.mu.Unlock()
		b.emit()
	}()
	token, _, passErr := b.pass(ctx)
	if passErr != nil {
		if ctx.Err() != nil {
			return nil
		}
		return passErr
	}
	if len(servers) == 0 {
		var err error
		servers, err = b.refreshServers(ctx)
		if err != nil {
			return err
		}
	}
	found := id == ""
	var wg sync.WaitGroup
	limit := make(chan struct{}, 3)
	for _, s := range servers {
		if id != "" && str(s, "id") != id {
			continue
		}
		found = true
		wg.Add(1)
		go func(server object) {
			defer wg.Done()
			select {
			case limit <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-limit }()
			if ctx.Err() != nil {
				return
			}
			pctx, cancel := context.WithTimeout(ctx, 35*time.Second)
			defer cancel()
			probe := newTunnel(b, settings, server, token, pctx)
			defer probe.close()
			delay, err := probe.realDelay(pctx, "https://www.google.com/generate_204")
			var latency any
			if err == nil {
				latency = delay
				if latency.(int64) < 1 {
					latency = int64(1)
				}
			}
			b.mu.Lock()
			if ctx.Err() == nil && b.pingEpoch == epoch && b.activeAccountID == accountID && str(b.settings, "transport") == str(settings, "transport") {
				result := object{"ms": latency, "measuredAt": millis(), "kind": "real-delay", "protocol": strings.ReplaceAll(probe.protocolName(), "http/", "h")}
				if err != nil {
					reason := "unavailable"
					if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timed out") {
						reason = "timeout"
					}
					result["reason"] = reason
				}
				b.latencies[str(server, "id")] = result
			}
			b.mu.Unlock()
			b.emit()
		}(s)
	}
	wg.Wait()
	if !found {
		return errors.New("Unknown location")
	}
	return nil
}
// Address-family discovery is optional and never gates or tears down a VPN.
func (b *Backend) refreshAddresses(t *proxyTunnel) {
	b.mu.Lock()
	if b.tunnel != t || b.connection != "connected" {
		b.mu.Unlock()
		return
	}
	base := copyObject(b.exit)
	if base == nil {
		base = object{}
	}
	pending := copyObject(base)
	pending["pending"] = true
	b.exit = pending
	b.mu.Unlock()
	b.emit()
	ctx, cancel := context.WithTimeout(healthProbeContext(t.ctx), 8*time.Second)
	defer cancel()
	if str(base, "ip") == "" {
		value, err := t.exit(ctx, "")
		if err == nil {
			base = value
		}
	}
	if str(base, "ip") != "" {
		base = t.addresses(ctx, base)
	}
	base["pending"] = false
	b.mu.Lock()
	if b.tunnel == t && b.connection == "connected" {
		b.exit = base
	}
	b.mu.Unlock()
	b.emit()
}

// Cached locations contain public endpoint metadata only; credentials remain separate.
func cachedServers(values []any) []object {
	result := []object{}
	if len(values) > 2000 {
		return result
	}
	for _, value := range values {
		server, ok := value.(map[string]any)
		if !ok {
			continue
		}
		host := str(server, "host")
		port := num(server, "port")
		if str(server, "id") == "" || len(str(server, "id")) > 512 || str(server, "country") == "" || len(str(server, "code")) < 2 || len(str(server, "code")) > 3 || len(host) > 253 || (net.ParseIP(host) == nil && !cachedHost.MatchString(host)) || port < 1 || port > 65535 || port != float64(int(port)) {
			continue
		}
		result = append(result, object{"id": str(server, "id"), "country": str(server, "country"), "code": str(server, "code"), "city": displayCity(str(server, "country"), str(server, "city")), "cityCode": str(server, "cityCode"), "host": host, "port": port})
	}
	return result
}

func (b *Backend) refreshProfile(ctx context.Context) (any, error) {
	b.mu.Lock()
	id := b.activeAccountID
	b.mu.Unlock()
	ctx = context.WithValue(ctx, accountContextKey{}, id)
	var result any
	var err error
	result, _, err = b.guardian(ctx, "status", "GET", true)
	if err == nil {
		d, _ := result.(map[string]any)
		if yes(d, "limited_bandwidth") {
			// Never record a successful refresh without obtaining the remaining-data value.
			if str(d, "quotaRemaining") == "" {
				_, headers, passErr := b.pass(ctx)
				if passErr != nil {
					err = fmt.Errorf("Could not refresh data remaining: %w", passErr)
				} else {
					d["quotaRemaining"] = headers.Get("x-quota-remaining")
					d["quotaLimit"] = headers.Get("x-quota-limit")
					d["quotaReset"] = headers.Get("x-quota-reset")
				}
			}
			if err == nil && str(d, "quotaRemaining") == "" {
				err = errors.New("The service returned no remaining-data value. Please try refreshing again.")
			}
		}
	}
	if err == nil {
		d, _ := result.(map[string]any)
		q := object{"limit": d["quotaLimit"], "remaining": d["quotaRemaining"], "reset": d["quotaReset"], "unlimited": d["limited_bandwidth"] == false}
		b.recordQuota(id, q)
		err = b.save()
	}

	b.emit()
	return result, err
}
