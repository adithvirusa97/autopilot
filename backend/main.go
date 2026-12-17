package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/mxschmitt/playwright-go"
	"github.com/rs/cors"
)

// ─── Models ───────────────────────────────────────────────────────

type ActionType string

const (
	ActionScroll   ActionType = "scroll"
	ActionSelect   ActionType = "select"
	ActionFillText ActionType = "fill_text"
	ActionSleep    ActionType = "sleep"
	ActionClick    ActionType = "click"
	ActionNavigate ActionType = "navigate"
)

type Action struct {
	ID       string            `json:"id"`
	Type     ActionType        `json:"type"`
	Selector string            `json:"selector,omitempty"`
	Value    string            `json:"value,omitempty"`
	Duration int               `json:"duration,omitempty"`
	Options  map[string]string `json:"options,omitempty"`
	Label    string            `json:"label"`
}

type TestCase struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Actions   []Action  `json:"actions"`
	CreatedAt time.Time `json:"created_at"`
}

type StepResult struct {
	ActionID   string     `json:"action_id"`
	ActionType ActionType `json:"action_type"`
	Label      string     `json:"label"`
	Status     string     `json:"status"` // "pass" | "fail" | "skip"
	Message    string     `json:"message"`
	Duration   int64      `json:"duration_ms"`
	StartedAt  time.Time  `json:"started_at"`
}

type TestResult struct {
	ID         string       `json:"id"`
	TestCaseID string       `json:"test_case_id"`
	TestName   string       `json:"test_name"`
	URL        string       `json:"url"`
	Status     string       `json:"status"` // "running"|"passed"|"failed"
	Steps      []StepResult `json:"steps"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt *time.Time   `json:"finished_at,omitempty"`
	TotalMs    int64        `json:"total_ms"`
	PassCount  int          `json:"pass_count"`
	FailCount  int          `json:"fail_count"`
	Headless   bool         `json:"headless"`
}

type SSEEvent struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}

// ─── Store ────────────────────────────────────────────────────────

type Store struct {
	mu      sync.RWMutex
	cases   map[string]*TestCase
	results map[string]*TestResult
}

func NewStore() *Store {
	s := &Store{
		cases:   make(map[string]*TestCase),
		results: make(map[string]*TestResult),
	}
	s.seed()
	return s
}

func (s *Store) seed() {
	tc := &TestCase{
		ID:        uuid.New().String(),
		Name:      "Example: Google Search",
		URL:       "https://www.google.com",
		CreatedAt: time.Now(),
		Actions: []Action{
			{ID: uuid.New().String(), Type: ActionSleep, Duration: 1000, Label: "Wait for page load"},
			{ID: uuid.New().String(), Type: ActionFillText, Selector: "input[name='q']", Value: "automation testing", Label: "Type search query"},
			{ID: uuid.New().String(), Type: ActionScroll, Duration: 300, Label: "Scroll down 300px"},
			{ID: uuid.New().String(), Type: ActionSleep, Duration: 500, Label: "Short pause"},
		},
	}
	s.cases[tc.ID] = tc
}

// ─── Playwright Engine ────────────────────────────────────────────

var (
	pwInstance *playwright.Playwright
	pwMu       sync.Mutex
)

func getPlaywright() (*playwright.Playwright, error) {
	pwMu.Lock()
	defer pwMu.Unlock()
	if pwInstance != nil {
		return pwInstance, nil
	}
	pw, err := playwright.Run()
	if err != nil {
		return nil, fmt.Errorf("could not start playwright: %w", err)
	}
	pwInstance = pw
	return pw, nil
}

// ─── Config (environment) ─────────────────────────────────────────

func envBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func frameGap() time.Duration {
	fps := envInt("SCREENCAST_FPS", 10)
	if fps > 30 {
		fps = 30
	}
	return time.Second / time.Duration(fps)
}

var (
	// Targets: by default only public internet addresses may be visited.
	allowPrivateTargets = envBool("ALLOW_PRIVATE_TARGETS", false)
	allowedHosts        = splitCSV(strings.ToLower(os.Getenv("ALLOWED_HOSTS")))

	// Manual control of the live browser (off in the public compose file).
	manualControlEnabled = envBool("ENABLE_MANUAL_CONTROL", true)

	// Run limits.
	maxRunSeconds = envInt("MAX_RUN_SECONDS", 300)
	maxActions    = envInt("MAX_ACTIONS", 50)
	maxSleepMS    = envInt("MAX_SLEEP_MS", 30000)

	// Live view bandwidth.
	screencastQuality = envInt("SCREENCAST_QUALITY", 60)
	minFrameGap       = frameGap()
)

// ─── Target guard (SSRF protection) ───────────────────────────────

func mustCIDRs(list ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// Ranges not covered by net.IP's Is* helpers.
var extraBlockedNets = mustCIDRs(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"64:ff9b::/96", "2001:db8::/32", "fec0::/10",
)

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, n := range extraBlockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Hosts like 2130706433, 127.1 or 0x7f.1 are parsed as IPv4 by browsers but
// not by net.ParseIP, so they would slip past an IP check. Refuse them.
var numericHost = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|[0-9]+)(\.(0[xX][0-9a-fA-F]+|[0-9]+))*$`)

type hostVerdict struct {
	ok  bool
	err string
	at  time.Time
}

var hostCache sync.Map // host -> hostVerdict

const hostCacheTTL = 30 * time.Second

func init() {
	go func() {
		for range time.Tick(time.Minute) {
			hostCache.Range(func(k, v any) bool {
				if time.Since(v.(hostVerdict).at) > hostCacheTTL {
					hostCache.Delete(k)
				}
				return true
			})
		}
	}()
}

func checkHost(host string) error {
	if v, ok := hostCache.Load(host); ok {
		hv := v.(hostVerdict)
		if time.Since(hv.at) < hostCacheTTL {
			if hv.ok {
				return nil
			}
			return errors.New(hv.err)
		}
	}
	err := checkHostUncached(host)
	hv := hostVerdict{ok: err == nil, at: time.Now()}
	if err != nil {
		hv.err = err.Error()
	}
	hostCache.Store(host, hv)
	return err
}

func checkHostUncached(host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("address %s is private or reserved", host)
		}
		return nil
	}
	if numericHost.MatchString(host) {
		return fmt.Errorf("ambiguous numeric host %q is not allowed", host)
	}
	lh := strings.ToLower(strings.TrimSuffix(host, "."))
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") ||
		strings.HasSuffix(lh, ".local") || strings.HasSuffix(lh, ".internal") {
		return fmt.Errorf("host %s is not allowed", host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("could not resolve %s", host)
	}
	for _, a := range addrs {
		if isBlockedIP(a.IP) {
			return fmt.Errorf("%s resolves to a private or reserved address", host)
		}
	}
	return nil
}

func hostAllowed(host string) bool {
	if len(allowedHosts) == 0 {
		return true
	}
	h := strings.ToLower(host)
	for _, a := range allowedHosts {
		if h == a || strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

// checkTarget validates a URL the browser is about to request.
// navigation=true also enforces the ALLOWED_HOSTS allowlist (page loads only,
// so third-party scripts/fonts/images on an allowed page keep working).
func checkTarget(raw string, navigation bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return fmt.Errorf("scheme %q is not allowed", u.Scheme)
	}
	host := u.Hostname()
	if host == "" || strings.Contains(host, "%") {
		return errors.New("invalid host")
	}
	if navigation && !hostAllowed(host) {
		return fmt.Errorf("host %s is not in the allowed list", host)
	}
	if allowPrivateTargets {
		return nil
	}
	return checkHost(host)
}

// installTargetGuard makes every request the page issues (including
// redirects, iframes, images, XHR) pass checkTarget.
func installTargetGuard(page playwright.Page) error {
	return page.Route("**/*", func(route playwright.Route) {
		req := route.Request()
		raw := req.URL()
		if strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "blob:") || raw == "about:blank" {
			_ = route.Continue()
			return
		}
		if err := checkTarget(raw, req.IsNavigationRequest()); err != nil {
			log.Printf("blocked request to %s: %v", raw, err)
			_ = route.Abort("blockedbyclient")
			return
		}
		_ = route.Continue()
	})
}

// ─── Selector resolution ──────────────────────────────────────────

var bareWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// cssIdent escapes characters that are not valid in a bare CSS identifier.
func cssIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r > 127 {
			b.WriteRune(r)
		} else {
			b.WriteByte('\\')
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cssAttr(attr, val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `"`, `\"`)
	return fmt.Sprintf(`[%s="%s"]`, attr, val)
}

// resolveSelector turns what the user typed into a Playwright selector.
//
//	id=email          -> [id="email"]
//	name=email        -> [name="email"]
//	class=form-control -> .form-control   (several classes: class=a b -> .a.b)
//	email             -> [id="email"], [name="email"], .email, email
//	                     (a bare word matches id, name or class; the plain tag
//	                      is kept so existing selectors like "input" still work)
//	anything else (#email, .field, input[name=q], xpath, text=...) is passed
//	through unchanged as a normal Playwright/CSS selector.
func resolveSelector(raw string) string {
	sel := strings.TrimSpace(raw)
	lower := strings.ToLower(sel)

	switch {
	case strings.HasPrefix(lower, "id="):
		return cssAttr("id", strings.TrimSpace(sel[3:]))
	case strings.HasPrefix(lower, "name="):
		return cssAttr("name", strings.TrimSpace(sel[5:]))
	case strings.HasPrefix(lower, "class="):
		classes := strings.Fields(sel[6:])
		if len(classes) == 0 {
			return sel
		}
		var b strings.Builder
		for _, c := range classes {
			b.WriteString("." + cssIdent(c))
		}
		return b.String()
	}

	if bareWord.MatchString(sel) {
		return strings.Join([]string{
			cssAttr("id", sel),
			cssAttr("name", sel),
			"." + cssIdent(sel),
			sel,
		}, ", ")
	}
	return sel
}

// sessionSlots caps concurrent Chromium sessions (each uses ~150-400 MB).
// Tune with MAX_SESSIONS.
var sessionSlots = make(chan struct{}, maxSessions())

func maxSessions() int {
	if v := os.Getenv("MAX_SESSIONS"); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return 4
}

// sendEvent delivers an SSE event but gives up if the client has gone away,
// so a disconnected client can never leave the run goroutine blocked forever.
func sendEvent(ctx context.Context, events chan<- SSEEvent, ev SSEEvent) {
	if events == nil {
		return
	}
	select {
	case events <- ev:
	case <-ctx.Done():
	}
}

// minFrameGap limits the live view to ~10 fps to keep bandwidth sane.
// minFrameGap is derived from SCREENCAST_FPS (see config block).

// startScreencast streams JPEG frames of this session's page into the same
// SSE channel as the step events. Frames are droppable: if the client or the
// channel is slow, frames are skipped instead of blocking the run.
func startScreencast(page playwright.Page, events chan<- SSEEvent) (func(), error) {
	cdp, err := page.Context().NewCDPSession(page)
	if err != nil {
		return nil, err
	}
	var stopped atomic.Bool
	var lastSent atomic.Int64

	cdp.On("Page.screencastFrame", func(ev map[string]interface{}) {
		if stopped.Load() {
			return
		}
		sid, _ := ev["sessionId"].(float64)
		// Always ack, otherwise Chromium stops sending frames.
		go cdp.Send("Page.screencastFrameAck", map[string]interface{}{"sessionId": int(sid)})

		now := time.Now().UnixNano()
		if now-lastSent.Load() < int64(minFrameGap) {
			return
		}
		data, _ := ev["data"].(string)
		if data == "" {
			return
		}
		select {
		case events <- SSEEvent{Type: "frame", Data: map[string]interface{}{"img": data}}:
			lastSent.Store(now)
		default: // channel full: drop this frame
		}
	})

	if _, err := cdp.Send("Page.startScreencast", map[string]interface{}{
		"format":        "jpeg",
		"quality":       screencastQuality,
		"maxWidth":      1280,
		"maxHeight":     720,
		"everyNthFrame": 1,
	}); err != nil {
		cdp.Detach()
		return nil, err
	}

	return func() {
		stopped.Store(true)
		cdp.Send("Page.stopScreencast", nil)
		cdp.Detach()
	}, nil
}

// execActions drives a real Chromium browser through all actions.
// headless=false opens a visible window on the host display.
// Pass events=nil for synchronous (non-streaming) usage.
func execActions(ctx context.Context, tc *TestCase, headless bool, events chan<- SSEEvent) *TestResult {
	// Always headless: every session gets its own Chromium and users watch it
	// through the CDP screencast, so no shared X display is needed.
	headless = true

	// reqCtx: the HTTP request (client still connected?). ctx: reqCtx plus the
	// hard run-time limit. Events go out on reqCtx so the final error still
	// reaches the client after a timeout.
	reqCtx := ctx
	ctx, cancel := context.WithTimeout(reqCtx, time.Duration(maxRunSeconds)*time.Second)
	defer cancel()
	result := &TestResult{
		ID:         uuid.New().String(),
		TestCaseID: tc.ID,
		TestName:   tc.Name,
		URL:        tc.URL,
		Status:     "running",
		Steps:      []StepResult{},
		StartedAt:  time.Now(),
		Headless:   headless,
	}
	start := time.Now()

	fail := func(msg string) *TestResult {
		sendEvent(reqCtx, events, SSEEvent{Type: "error", Data: map[string]interface{}{"message": msg}})
		result.Status = "failed"
		now := time.Now()
		result.FinishedAt = &now
		result.TotalMs = time.Since(start).Milliseconds()
		return result
	}

	if len(tc.Actions) > maxActions {
		return fail(fmt.Sprintf("too many actions (%d); the limit is %d", len(tc.Actions), maxActions))
	}

	select {
	case sessionSlots <- struct{}{}:
		defer func() { <-sessionSlots }()
	default:
		return fail("server busy: too many active sessions, please try again shortly")
	}

	pw, err := getPlaywright()
	if err != nil {
		return fail(err.Error())
	}

	launchOpts := playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(headless),
		// Required when Chromium runs as root inside Docker
		Args: []string{
			"--no-sandbox",
			"--disable-setuid-sandbox",
			"--disable-dev-shm-usage",
			"--disable-gpu",
		},
	}
	// When running in Docker we use the system Chromium installed via apt.
	if chromePath := os.Getenv("CHROMIUM_PATH"); chromePath != "" {
		launchOpts.ExecutablePath = playwright.String(chromePath)
	}
	browser, err := pw.Chromium.Launch(launchOpts)
	if err != nil {
		return fail(fmt.Sprintf("could not launch browser: %v", err))
	}
	defer browser.Close()

	page, err := browser.NewPage(playwright.BrowserNewPageOptions{
		Viewport:        &playwright.Size{Width: 1280, Height: 720},
		ServiceWorkers:  playwright.ServiceWorkerPolicyBlock, // service workers bypass request routing
		AcceptDownloads: playwright.Bool(false),              // don't let pages fill the disk
	})
	if err != nil {
		return fail(fmt.Sprintf("could not open page: %v", err))
	}

	// Fail closed: every request this page makes must pass the target guard.
	if err := installTargetGuard(page); err != nil {
		return fail(fmt.Sprintf("could not install network guard: %v", err))
	}

	// Manual control: let the UI forward mouse/keyboard input to this session.
	if events != nil && manualControlEnabled {
		sid := uuid.NewString()
		registerLiveSession(sid, page)
		defer unregisterLiveSession(sid)
		sendEvent(reqCtx, events, SSEEvent{Type: "session", Data: map[string]interface{}{"session_id": sid}})
	}

	// Live view: frames flow over this session's own SSE stream.
	if events != nil {
		if stop, err := startScreencast(page, events); err != nil {
			log.Printf("screencast unavailable: %v", err)
		} else {
			defer stop()
		}
	}

	// Navigate to the base URL before running actions
	if err := checkTarget(tc.URL, true); err != nil {
		return fail(fmt.Sprintf("target not allowed: %v\n\nFor local development set ALLOW_PRIVATE_TARGETS=true.", err))
	}
	if _, err := page.Goto(tc.URL, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateDomcontentloaded,
		Timeout:   playwright.Float(15000),
	}); err != nil {
		return fail(fmt.Sprintf("initial navigation to %s failed: %v\n\nIf the target app runs on your host machine, use host.docker.internal instead of localhost.\nExample: http://host.docker.internal:9001/data-form", tc.URL, err))
	}

	for i, action := range tc.Actions {
		if ctx.Err() != nil {
			if reqCtx.Err() != nil {
				return fail("run cancelled: client disconnected")
			}
			return fail(fmt.Sprintf("run exceeded the %ds time limit", maxRunSeconds))
		}
		stepStart := time.Now()

		if events != nil {
			sendEvent(reqCtx, events, SSEEvent{Type: "step_start", Data: map[string]interface{}{
				"index":       i,
				"action_id":   action.ID,
				"action_type": string(action.Type),
				"label":       action.Label,
				"selector":    action.Selector,
				"value":       action.Value,
				"duration":    action.Duration,
			}})
		}

		step := StepResult{
			ActionID:   action.ID,
			ActionType: action.Type,
			Label:      action.Label,
			StartedAt:  stepStart,
		}

		switch action.Type {

		case ActionNavigate:
			target := action.Value
			if target == "" {
				target = tc.URL
			}
			if err := checkTarget(target, true); err != nil {
				step.Status = "fail"
				step.Message = fmt.Sprintf("navigation blocked: %v", err)
			} else if _, err := page.Goto(target, playwright.PageGotoOptions{
				WaitUntil: playwright.WaitUntilStateDomcontentloaded,
				Timeout:   playwright.Float(15000),
			}); err != nil {
				step.Status = "fail"
				step.Message = fmt.Sprintf("navigation failed: %v", err)
			} else {
				step.Status = "pass"
				step.Message = fmt.Sprintf("Navigated to %s", target)
			}

		case ActionSleep:
			dur := action.Duration
			if dur == 0 {
				dur = 500
			}
			if dur < 0 {
				dur = 0
			}
			if dur > maxSleepMS {
				dur = maxSleepMS
			}
			select {
			case <-time.After(time.Duration(dur) * time.Millisecond):
			case <-ctx.Done():
			}
			step.Status = "pass"
			step.Message = fmt.Sprintf("Waited %dms", dur)

		case ActionScroll:
			px := action.Duration
			if px == 0 {
				px = 500
			}
			if err := page.Mouse().Wheel(0, float64(px)); err != nil {
				step.Status = "fail"
				step.Message = fmt.Sprintf("scroll failed: %v", err)
			} else {
				step.Status = "pass"
				step.Message = fmt.Sprintf("Scrolled %dpx down the page", px)
			}

		case ActionFillText:
			if action.Selector == "" {
				step.Status = "fail"
				step.Message = "No selector provided"

			} else if action.Value == "" {
				step.Status = "fail"
				step.Message = "No text value provided"

			} else {

				_, err := page.WaitForSelector(
					resolveSelector(action.Selector),
					playwright.PageWaitForSelectorOptions{
						Timeout: playwright.Float(15000),
						State: playwright.WaitForSelectorStateVisible,
					},
				)

				if err != nil {
					step.Status = "fail"
					step.Message = fmt.Sprintf(
						"selector not found: %s (%v)",
						action.Selector,
						err,
					)

				} else if err := page.Fill(
					resolveSelector(action.Selector),
					action.Value,
					playwright.PageFillOptions{
						Timeout: playwright.Float(15000),
					},
				); err != nil {

					step.Status = "fail"
					step.Message = fmt.Sprintf(
						"fill failed: %v",
						err,
					)

				} else {
					step.Status = "pass"
					step.Message = fmt.Sprintf(
						`Typed "%s" into %s`,
						action.Value,
						action.Selector,
					)
				}
			}

		case ActionSelect:
			if action.Selector == "" {
				step.Status = "fail"
				step.Message = "No selector provided"
			} else if _, err := page.SelectOption(resolveSelector(action.Selector),
				playwright.SelectOptionValues{Values: &[]string{action.Value}},
				playwright.PageSelectOptionOptions{Timeout: playwright.Float(5000)},
			); err != nil {
				step.Status = "fail"
				step.Message = fmt.Sprintf("select failed: %v", err)
			} else {
				step.Status = "pass"
				step.Message = fmt.Sprintf(`Selected "%s" in %s`, action.Value, action.Selector)
			}

		case ActionClick:
			if action.Selector == "" {
				step.Status = "fail"
				step.Message = "No selector provided"
			} else if err := page.Click(action.Selector, playwright.PageClickOptions{
				Timeout: playwright.Float(5000),
			}); err != nil {
				step.Status = "fail"
				step.Message = fmt.Sprintf("click failed: %v", err)
			} else {
				step.Status = "pass"
				step.Message = fmt.Sprintf("Clicked %s", action.Selector)
			}

		default:
			step.Status = "skip"
			step.Message = "Unknown action type — skipped"
		}

		step.Duration = time.Since(stepStart).Milliseconds()
		result.Steps = append(result.Steps, step)
		if step.Status == "pass" {
			result.PassCount++
		} else if step.Status == "fail" {
			result.FailCount++
		}

		if events != nil {
			sendEvent(reqCtx, events, SSEEvent{Type: "step_done", Data: map[string]interface{}{
				"index":       i,
				"action_id":   step.ActionID,
				"action_type": string(step.ActionType),
				"label":       step.Label,
				"status":      step.Status,
				"message":     step.Message,
				"duration_ms": step.Duration,
			}})
		}
	}

	now := time.Now()
	result.FinishedAt = &now
	result.TotalMs = time.Since(start).Milliseconds()
	if result.FailCount > 0 {
		result.Status = "failed"
	} else {
		result.Status = "passed"
	}
	return result
}

func runSync(ctx context.Context, tc *TestCase, headless bool) *TestResult {
	return execActions(ctx, tc, headless, nil)
}

func runStream(ctx context.Context, tc *TestCase, headless bool, events chan<- SSEEvent, done chan<- *TestResult) {
	sendEvent(ctx, events, SSEEvent{Type: "start", Data: map[string]interface{}{
		"test_name":   tc.Name,
		"url":         tc.URL,
		"total_steps": len(tc.Actions),
		"headless":    headless,
		"started_at":  time.Now(),
	}})

	result := execActions(ctx, tc, headless, events)

	sendEvent(ctx, events, SSEEvent{Type: "done", Data: map[string]interface{}{
		"result_id":   result.ID,
		"status":      result.Status,
		"pass_count":  result.PassCount,
		"fail_count":  result.FailCount,
		"total_ms":    result.TotalMs,
		"finished_at": result.FinishedAt,
	}})

	done <- result
}

// ─── Handlers ─────────────────────────────────────────────────────

type Server struct {
	store *Store
}

// ─── Manual control (live input forwarding) ───────────────────────

var (
	liveMu       sync.RWMutex
	liveSessions = map[string]playwright.Page{}
)

func registerLiveSession(id string, page playwright.Page) {
	liveMu.Lock()
	liveSessions[id] = page
	liveMu.Unlock()
}

func unregisterLiveSession(id string) {
	liveMu.Lock()
	delete(liveSessions, id)
	liveMu.Unlock()
}

// InputEvent is one user input forwarded from the live view.
// X/Y are normalised (0..1) within the page viewport.
type InputEvent struct {
	Kind   string  `json:"kind"`   // mouse | wheel | key | text
	Action string  `json:"action"` // mouse: move|down|up   key: down|up
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Button string  `json:"button"` // left|middle|right
	Clicks int     `json:"clicks"`
	DX     float64 `json:"dx"`
	DY     float64 `json:"dy"`
	Key    string  `json:"key"`
	Text   string  `json:"text"`
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func mouseButton(b string) *playwright.MouseButton {
	switch b {
	case "right":
		return playwright.MouseButtonRight
	case "middle":
		return playwright.MouseButtonMiddle
	}
	return playwright.MouseButtonLeft
}

func applyInput(page playwright.Page, vp *playwright.Size, e InputEvent) error {
	px := clamp01(e.X) * float64(vp.Width)
	py := clamp01(e.Y) * float64(vp.Height)

	switch e.Kind {
	case "mouse":
		switch e.Action {
		case "move":
			return page.Mouse().Move(px, py)
		case "down":
			if err := page.Mouse().Move(px, py); err != nil {
				return err
			}
			opts := playwright.MouseDownOptions{Button: mouseButton(e.Button)}
			if e.Clicks > 0 {
				opts.ClickCount = playwright.Int(e.Clicks)
			}
			return page.Mouse().Down(opts)
		case "up":
			opts := playwright.MouseUpOptions{Button: mouseButton(e.Button)}
			if e.Clicks > 0 {
				opts.ClickCount = playwright.Int(e.Clicks)
			}
			return page.Mouse().Up(opts)
		}
	case "wheel":
		return page.Mouse().Wheel(e.DX, e.DY)
	case "key":
		if e.Key == "" || len(e.Key) > 32 {
			return nil
		}
		switch e.Action {
		case "down":
			return page.Keyboard().Down(e.Key)
		case "up":
			return page.Keyboard().Up(e.Key)
		}
	case "text":
		if e.Text != "" && len(e.Text) <= 10000 {
			return page.Keyboard().InsertText(e.Text)
		}
	}
	return nil
}

// SessionInput applies a batch of input events, in order, to a live session.
func (s *Server) SessionInput(w http.ResponseWriter, r *http.Request) {
	if !manualControlEnabled {
		http.Error(w, `{"error":"manual control is disabled"}`, http.StatusForbidden)
		return
	}
	sid := mux.Vars(r)["sid"]
	liveMu.RLock()
	page, ok := liveSessions[sid]
	liveMu.RUnlock()
	if !ok {
		http.Error(w, `{"error":"session not found or already finished"}`, http.StatusNotFound)
		return
	}

	var events []InputEvent
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&events); err != nil {
		http.Error(w, `{"error":"invalid input payload"}`, http.StatusBadRequest)
		return
	}
	if len(events) > 200 {
		events = events[:200]
	}

	vp := page.ViewportSize()
	if vp == nil {
		vp = &playwright.Size{Width: 1280, Height: 720}
	}
	for _, e := range events {
		if err := applyInput(page, vp, e); err != nil {
			log.Printf("input %s/%s failed: %v", e.Kind, e.Action, err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeSSE(w http.ResponseWriter, ev SSEEvent) {
	b, _ := json.Marshal(ev)
	fmt.Fprintf(w, "data: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) StreamRun(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.RLock()
	tc, ok := s.store.cases[id]
	s.store.mu.RUnlock()
	if !ok {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: {\"type\":\"error\",\"data\":{\"message\":\"test not found\"}}\n\n")
		if f, ok2 := w.(http.Flusher); ok2 {
			f.Flush()
		}
		return
	}

	headless := true // always headless; live view comes from screencast frames

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	events := make(chan SSEEvent, 64)
	doneCh := make(chan *TestResult, 1)
	ctx := r.Context() // cancelled when the client disconnects -> browser is closed

	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("panic in runStream: %v", r)
				sendEvent(ctx, events, SSEEvent{Type: "error", Data: map[string]interface{}{
					"message": fmt.Sprintf("internal panic: %v", r),
				}})
				select {
				case doneCh <- &TestResult{Status: "failed"}:
				default:
				}
			}
		}()
		runStream(ctx, tc, headless, events, doneCh)
	}()

	// Comment lines keep the stream alive through proxies (Cloudflare closes
	// connections that are idle for ~100s).
	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			fmt.Fprint(w, ": ping\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case ev, open := <-events:
			if !open {
				return
			}
			writeSSE(w, ev)
		case result := <-doneCh:
		drain:
			for {
				select {
				case ev := <-events:
					writeSSE(w, ev)
				default:
					break drain
				}
			}
			s.store.mu.Lock()
			s.store.results[result.ID] = result
			s.store.mu.Unlock()
			return
		}
	}
}

func (s *Server) RunTestCase(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.RLock()
	tc, ok := s.store.cases[id]
	s.store.mu.RUnlock()
	if !ok {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}

	var body struct {
		Headless *bool `json:"headless"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	headless := true
	if body.Headless != nil {
		headless = *body.Headless
	}
	headless = true // always headless

	result := runSync(r.Context(), tc, headless)
	s.store.mu.Lock()
	s.store.results[result.ID] = result
	s.store.mu.Unlock()
	json.NewEncoder(w).Encode(result)
}

func (s *Server) ListTestCases(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	list := make([]*TestCase, 0, len(s.store.cases))
	for _, tc := range s.store.cases {
		list = append(list, tc)
	}
	json.NewEncoder(w).Encode(list)
}

func (s *Server) CreateTestCase(w http.ResponseWriter, r *http.Request) {
	var tc TestCase
	if err := json.NewDecoder(r.Body).Decode(&tc); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tc.ID = uuid.New().String()
	tc.CreatedAt = time.Now()
	for i := range tc.Actions {
		if tc.Actions[i].ID == "" {
			tc.Actions[i].ID = uuid.New().String()
		}
	}
	s.store.mu.Lock()
	s.store.cases[tc.ID] = &tc
	s.store.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(tc)
}

func (s *Server) GetTestCase(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.RLock()
	tc, ok := s.store.cases[id]
	s.store.mu.RUnlock()
	if !ok {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	json.NewEncoder(w).Encode(tc)
}

func (s *Server) UpdateTestCase(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var tc TestCase
	if err := json.NewDecoder(r.Body).Decode(&tc); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	tc.ID = id
	s.store.mu.Lock()
	s.store.cases[id] = &tc
	s.store.mu.Unlock()
	json.NewEncoder(w).Encode(tc)
}

func (s *Server) DeleteTestCase(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.Lock()
	delete(s.store.cases, id)
	s.store.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ListResults(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	list := make([]*TestResult, 0, len(s.store.results))
	for _, res := range s.store.results {
		list = append(list, res)
	}
	json.NewEncoder(w).Encode(list)
}

func (s *Server) GetResult(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.RLock()
	res, ok := s.store.results[id]
	s.store.mu.RUnlock()
	if !ok {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	json.NewEncoder(w).Encode(res)
}

func (s *Server) DeleteResult(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.store.mu.Lock()
	delete(s.store.results, id)
	s.store.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) Health(w http.ResponseWriter, r *http.Request) {
	fmt.Println("In Health")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "time": time.Now().Format(time.RFC3339)})
}

// ─── Main ─────────────────────────────────────────────────────────

func main() {
	// Docker build-time pre-install: run `server --pw-install` then exit
	for _, arg := range os.Args[1:] {
		if arg == "--pw-install" {
			// driver only; the apt Chromium is launched via CHROMIUM_PATH
			if err := playwright.Install(&playwright.RunOptions{SkipInstallBrowsers: true}); err != nil {
				log.Fatalf("pw-install failed: %v", err)
			}
			log.Println("Playwright driver installed.")
			os.Exit(0)
		}
	}

	store := NewStore()
	srv := &Server{store: store}

	r := mux.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			req.Body = http.MaxBytesReader(w, req.Body, 1<<20) // 1 MB
			next.ServeHTTP(w, req)
		})
	})
	r.HandleFunc("/api/tests/{id}/stream", srv.StreamRun).Methods("GET", "OPTIONS")

	api := r.PathPrefix("").Subrouter()
	api.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			next.ServeHTTP(w, r)
		})
	})
	api.HandleFunc("/health", srv.Health).Methods("GET")
	api.HandleFunc("/api/tests", srv.ListTestCases).Methods("GET")
	api.HandleFunc("/api/tests", srv.CreateTestCase).Methods("POST")
	api.HandleFunc("/api/tests/{id}", srv.GetTestCase).Methods("GET")
	api.HandleFunc("/api/tests/{id}", srv.UpdateTestCase).Methods("PUT")
	api.HandleFunc("/api/tests/{id}", srv.DeleteTestCase).Methods("DELETE")
	api.HandleFunc("/api/tests/{id}/run", srv.RunTestCase).Methods("POST")
	api.HandleFunc("/api/sessions/{sid}/input", srv.SessionInput).Methods("POST")
	api.HandleFunc("/api/results", srv.ListResults).Methods("GET")
	api.HandleFunc("/api/results/{id}", srv.GetResult).Methods("GET")
	api.HandleFunc("/api/results/{id}", srv.DeleteResult).Methods("DELETE")

	// Same-origin by default (the frontend proxies /api). Only add CORS headers
	// when explicit origins are configured.
	var handler http.Handler = r
	if origins := splitCSV(os.Getenv("ALLOWED_ORIGINS")); len(origins) > 0 {
		handler = cors.New(cors.Options{
			AllowedOrigins: origins,
			AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
			AllowedHeaders: []string{"Content-Type"},
		}).Handler(r)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8030"
	}

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
		// No global WriteTimeout: SSE streams are long-lived.
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	go func() {
		log.Printf("🚀 Backend listening on :%s (private targets: %v, manual control: %v)", port, allowPrivateTargets, manualControlEnabled)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	<-sigCtx.Done()
	log.Println("shutting down: waiting for active runs to finish (max 30s)…")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("forced shutdown: %v", err)
	}
}