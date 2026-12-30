// Package engine orchestrates scans, the Docker event watcher, background
// CVE scans and notifications.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keelwatch/keelwatch/internal/docker"
	"github.com/keelwatch/keelwatch/internal/model"
	"github.com/keelwatch/keelwatch/internal/notify"
	"github.com/keelwatch/keelwatch/internal/registry"
	"github.com/keelwatch/keelwatch/internal/scan"
	"github.com/keelwatch/keelwatch/internal/store"
)

type Config struct {
	ScanInterval   time.Duration
	RegistryTTL    time.Duration
	CVETTL         time.Duration
	ComposeDirs    []string
	DaemonJSONPath string
	CheckUpdates   bool
	NotifyMinSev   model.Severity
	BaseURL        string
	// AfterCommit runs (in its own goroutine) after each saved scan; agent mode pushes to the hub here.
	AfterCommit func(context.Context)
}

type Engine struct {
	cfg    Config
	dc     *docker.Client
	reg    registry.Checker
	cve    scan.CVEScanner
	st     *store.Store
	notif  *notify.Notifier
	log    *slog.Logger
	now    func() time.Time
	mu     sync.Mutex
	busy   bool
	trig   chan struct{}
	cveQ   chan cveJob
	queued sync.Map // image id -> bool
	sendMu sync.Mutex

	retryEvery time.Duration
	retry      *time.Timer
	hmu        sync.RWMutex
	healthCmds map[string]string
	lastAlert  map[string]*alertWindow
	lastSeen   map[string]inspected // container ID -> last readable inspect
}

type cveJob struct{ ref, id string }

func New(cfg Config, dc *docker.Client, reg registry.Checker, cve scan.CVEScanner, st *store.Store, n *notify.Notifier, log *slog.Logger) *Engine {
	if cfg.ScanInterval == 0 {
		cfg.ScanInterval = 30 * time.Minute
	}
	if cfg.RegistryTTL == 0 {
		cfg.RegistryTTL = 6 * time.Hour
	}
	if cfg.CVETTL == 0 {
		cfg.CVETTL = 24 * time.Hour
	}
	if cfg.NotifyMinSev == "" {
		cfg.NotifyMinSev = model.SevHigh
	}
	return &Engine{cfg: cfg, dc: dc, reg: reg, cve: cve, st: st, notif: n, log: log, now: func() time.Time { return time.Now().UTC() },
		trig: make(chan struct{}, 1), cveQ: make(chan cveJob, 256), healthCmds: map[string]string{}, lastAlert: map[string]*alertWindow{}, retryEvery: time.Minute}
}

// SetAfterCommit installs the post-scan hook (agent mode). Call before Run.
func (e *Engine) SetAfterCommit(fn func(context.Context)) { e.cfg.AfterCommit = fn }

func (e *Engine) Busy() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.busy
}

func (e *Engine) CVEEnabled() bool { return e.cve != nil && e.cve.Available() }

// Trigger requests a scan soon (coalesced).
func (e *Engine) Trigger() {
	select {
	case e.trig <- struct{}{}:
	default:
	}
}

// Run starts the scheduler, event watcher and CVE worker. Blocks until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	go e.watchEvents(ctx)
	if e.CVEEnabled() {
		go e.cveWorker(ctx)
	}
	e.ScanNow(ctx)
	t := time.NewTicker(e.cfg.ScanInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.ScanNow(ctx)
		case <-e.trig:
			// debounce bursts of events (compose up starts many containers)
			select {
			case <-time.After(15 * time.Second):
			case <-ctx.Done():
				return
			}
			e.ScanNow(ctx)
		}
	}
}

// ScanNow scans unless a scan is already running.
func (e *Engine) ScanNow(ctx context.Context) {
	e.mu.Lock()
	if e.busy {
		e.mu.Unlock()
		return
	}
	e.busy = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.busy = false; e.mu.Unlock() }()
	start := time.Now()
	snap, err := e.scan(ctx)
	if err != nil {
		e.log.Error("scan failed", "err", err)
		if ctx.Err() == nil { // not just shutting down
			e.recordFailure(ctx, err)
			e.mu.Lock()
			if e.retry != nil {
				e.retry.Stop() // one pending retry, however many scans fail
			}
			e.retry = time.AfterFunc(e.retryEvery, e.Trigger)
			e.mu.Unlock()
		}
		return
	}
	snap.DurationMs = time.Since(start).Milliseconds()
	toNotify := e.commit(ctx, snap)
	go e.sendFindings(ctx, snap, toNotify)
	e.log.Info("scan complete", "score", snap.Score, "findings", len(snap.Findings), "containers", len(snap.Containers), "ms", snap.DurationMs)
}

// announceFailureAfter leaves time for a Docker restart before anyone is alerted.
const announceFailureAfter = 5 * time.Minute

// recordFailure keeps the failure for the dashboard and announces it once if it
// lasts, whatever the minimum severity: until it is fixed nothing else is reported.
func (e *Engine) recordFailure(ctx context.Context, scanErr error) {
	now := e.now()
	var f store.ScanFailure
	host := ""
	_ = e.st.Update(func(s *store.State) {
		if s.ScanFailure == nil {
			s.ScanFailure = &store.ScanFailure{Since: now}
		}
		s.ScanFailure.Error = scanErr.Error()
		f = *s.ScanFailure
		if s.Snapshot != nil {
			host = s.Snapshot.Host.Name
		}
	})
	if f.Notified || now.Sub(f.Since) < announceFailureAfter || e.notif == nil || !e.notif.Enabled() {
		return
	}
	err := e.notif.Send(ctx, notify.Message{Title: "Keelwatch [" + orHost(host) + "]: scans are failing",
		Body: "This host is not being checked since " + f.Since.Format(time.RFC3339) + ".\n" + f.Error, Severity: string(model.SevCritical), URL: e.cfg.BaseURL})
	if err != nil {
		e.log.Warn("notify failed", "err", err)
		if !errors.Is(err, notify.ErrPartial) {
			return
		}
	}
	_ = e.st.Update(func(s *store.State) {
		if s.ScanFailure != nil {
			s.ScanFailure.Notified = true
		}
	})
}

// ScanOnce runs a single synchronous scan (used by the CLI `scan` command).
func (e *Engine) ScanOnce(ctx context.Context) (*model.Snapshot, error) {
	start := time.Now()
	snap, err := e.scan(ctx)
	if err != nil {
		return nil, err
	}
	// Run queued CVE scans inline so the one-shot report includes them.
	if e.CVEEnabled() {
		for len(e.cveQ) > 0 {
			j := <-e.cveQ
			res := e.scanImage(ctx, j)
			e.saveCVE(res, j.id)
			e.queued.Delete(j.id)
		}
		if snap, err = e.scan(ctx); err != nil {
			return nil, err
		}
	}
	snap.DurationMs = time.Since(start).Milliseconds()
	e.sendFindings(ctx, snap, e.commit(ctx, snap)) // wait: the CLI exits right after this
	return snap, nil
}

type inspected struct {
	c   docker.ContainerJSON
	img *docker.ImageInspect
}

func (e *Engine) scan(ctx context.Context) (*model.Snapshot, error) {
	now := e.now()
	snap := &model.Snapshot{ScannedAt: now}
	info, err := e.dc.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot reach Docker: %w", err)
	}
	ver, err := e.dc.Version(ctx)
	if err != nil {
		snap.Errors = append(snap.Errors, "version: "+err.Error())
	}
	var bridge *docker.Network
	if n, err := e.dc.Network(ctx, "bridge"); err == nil {
		bridge = &n
	}
	var df *docker.DiskUsage
	if d, err := e.dc.DiskUsage(ctx); err == nil {
		df = &d
	} else {
		snap.Errors = append(snap.Errors, "disk usage: "+err.Error())
	}
	dj, err := scan.ReadDaemonJSON(e.cfg.DaemonJSONPath)
	if err != nil {
		snap.Errors = append(snap.Errors, err.Error())
	}
	list, err := e.dc.Containers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	images, imagesErr := e.dc.Images(ctx)
	if imagesErr != nil {
		snap.Errors = append(snap.Errors, "list images: "+imagesErr.Error())
	}

	// Inspect containers and the images they use.
	imgCache := map[string]*docker.ImageInspect{}
	var imu sync.Mutex
	getImg := func(id string) *docker.ImageInspect {
		imu.Lock()
		if im, ok := imgCache[id]; ok {
			imu.Unlock()
			return im
		}
		imu.Unlock()
		im, err := e.dc.InspectImage(ctx, id)
		imu.Lock()
		defer imu.Unlock()
		if err != nil {
			imgCache[id] = nil
			return nil
		}
		imgCache[id] = &im
		return &im
	}
	warn := func(what string, err error) { // for the parallel steps
		imu.Lock()
		snap.Errors = append(snap.Errors, what+": "+err.Error())
		imu.Unlock()
	}
	ins := make([]inspected, len(list))
	parallel(len(list), 4, func(i int) {
		c, err := e.dc.InspectContainer(ctx, list[i].ID)
		if err != nil {
			if !docker.Gone(err) {
				warn("inspect container "+list[i].ID, err)
				// shortcut: kept in memory only, so not across a restart of Keelwatch.
				if ins[i] = e.lastSeen[list[i].ID]; ins[i].c.ID != "" {
					ins[i].c.State.Status, ins[i].c.State.Running = list[i].State, list[i].State == "running"
				}
			}
			return
		}
		ins[i] = inspected{c: c, img: getImg(c.Image)}
	})
	var all []inspected
	e.lastSeen = map[string]inspected{}
	for _, x := range ins {
		if x.c.ID != "" {
			all = append(all, x)
			e.lastSeen[x.c.ID] = x
		}
	}

	var findings []model.Finding
	findings = append(findings, scan.HostRules(info, ver, bridge, df, dj)...)
	findings = append(findings, scan.ComposeRules(e.cfg.ComposeDirs)...)

	health := map[string]string{}
	for _, x := range all {
		findings = append(findings, scan.ContainerRules(x.c, x.img)...)
		health[x.c.DisplayName()] = scan.HealthCmd(x.c)
	}
	e.hmu.Lock()
	e.healthCmds = maps.Clone(health) // events change it while this scan goes on
	e.hmu.Unlock()

	// Runtime: processes + resources of running containers.
	type rt struct {
		f    []model.Finding
		seen map[string]bool
		cpu  float64
		mem  float64
	}
	rts := make([]rt, len(all))
	var baselines map[string]store.Baseline
	lastProcs := map[string][]model.Finding{} // container ID -> process findings of the last scan
	e.st.View(func(s *store.State) {
		if s.Snapshot != nil {
			for _, f := range s.Snapshot.Findings {
				if strings.HasPrefix(f.Rule, "proc-") {
					f.Suppressed = false // commit decides again
					lastProcs[f.TargetID] = append(lastProcs[f.TargetID], f)
				}
			}
		}
		baselines = map[string]store.Baseline{}
		for k, v := range s.Baselines {
			cp := store.Baseline{Image: v.Image, Scans: v.Scans, Processes: map[string]bool{}}
			for p := range v.Processes {
				cp.Processes[p] = true
			}
			baselines[k] = cp
		}
	})
	parallel(len(all), 4, func(i int) {
		c := all[i].c
		if !c.State.Running {
			return
		}
		name := c.DisplayName()
		if top, err := e.dc.Top(ctx, c.ID); err == nil {
			bl, ok := baselines[name]
			learning := !ok || bl.Image != c.Image || bl.Scans < scan.LearningScans
			var base map[string]bool
			if ok && bl.Image == c.Image {
				base = bl.Processes
			}
			f, seen := scan.ProcessRules(c, top.Commands(), base, learning)
			rts[i].f, rts[i].seen = append(rts[i].f, f...), seen
		} else if !docker.Gone(err) {
			warn("processes of "+name, err)
			rts[i].f = append(rts[i].f, lastProcs[c.ID]...)
		}
		if s, err := e.dc.Stats(ctx, c.ID); err == nil {
			rts[i].cpu, rts[i].mem = s.CPUPercent(), s.MemPercent()
			rts[i].f = append(rts[i].f, scan.ResourceRules(c, s)...)
		}
	})
	for _, r := range rts {
		findings = append(findings, r.f...)
	}

	// Outdated images: registry checks (cached) + CVE results (cached).
	imgByID := map[string]docker.ImageSummary{}
	for _, im := range images {
		imgByID[im.ID] = im
	}
	type refKey struct{ ref, id string }
	var refs []refKey
	seenRef := map[refKey]bool{}
	for _, x := range all {
		k := refKey{x.c.Config.Image, x.c.Image}
		if !seenRef[k] {
			seenRef[k] = true
			refs = append(refs, k)
		}
	}
	updates := map[string]*model.UpdateStatus{}
	var scans map[string]*model.ImageScan
	e.st.View(func(s *store.State) {
		for k, v := range s.Updates {
			cp := *v
			updates[k] = &cp
		}
		scans = map[string]*model.ImageScan{}
		for k, v := range s.ImageScans {
			scans[k] = v
		}
	})
	if e.cfg.CheckUpdates && e.reg != nil {
		var umu sync.Mutex
		parallel(len(refs), 4, func(i int) {
			r := refs[i]
			umu.Lock()
			cur := updates[r.ref]
			umu.Unlock()
			if cur != nil && !due(now, cur.CheckedAt, cur.FailedAt, updateFailed(cur), e.cfg.RegistryTTL) {
				return
			}
			st := e.reg.Check(ctx, r.ref, imgByID[r.id].RepoDigests)
			if updateFailed(st) && cur != nil && cur.RemoteDigs != "" && !(st.NoTags && cur.NoTags) { // keep what is still known
				kept := *cur
				kept.LastError, kept.FailedAt = st.Error, st.CheckedAt
				if st.NoTags {
					kept.RemoteDigs = st.RemoteDigs
				}
				st = &kept
			}
			umu.Lock()
			updates[r.ref] = st
			umu.Unlock()
		})
	}
	// The registry's answer is cached per tag; whether it is news depends on the local image.
	updateOf := func(ref string, local []string) *model.UpdateStatus {
		u := updates[ref]
		if u == nil || u.RemoteDigs == "" || len(local) == 0 {
			return u
		}
		cp := *u
		cp.DigestNew = registry.DigestChanged(local, u.RemoteDigs)
		return &cp
	}
	for _, r := range refs {
		var created time.Time
		if im, ok := imgByID[r.id]; ok {
			created = time.Unix(im.Created, 0).UTC()
		}
		findings = append(findings, scan.UpdateRules(r.ref, r.id, updateOf(r.ref, imgByID[r.id].RepoDigests), created, now)...)
		if s := scans[r.id]; s != nil {
			findings = append(findings, scan.ImageScanRules(s)...)
			if msg := s.Error + s.LastError; msg != "" { // only one of them is set
				snap.Errors = append(snap.Errors, "CVE scan failed for "+r.ref+": "+msg)
			}
		}
		if e.CVEEnabled() {
			if s := scans[r.id]; s == nil || due(now, s.ScannedAt, s.FailedAt, s.Error != "", e.cfg.CVETTL) {
				e.enqueueCVE(r.ref, r.id)
			}
		}
	}

	// Views.
	for i, x := range all {
		c := x.c
		v := model.ContainerView{ID: c.ID, Name: c.DisplayName(), Image: c.Config.Image, ImageID: c.Image, State: c.State.Status,
			Restarts: c.RestartCount, CPU: round1(rts[i].cpu), Mem: round1(rts[i].mem)}
		if c.State.Health != nil {
			v.Health = c.State.Health.Status
		}
		net := c // `network_mode: service:x` means x's networks and ports
		if owner, ok := strings.CutPrefix(c.HostConfig.NetworkMode, "container:"); ok {
			for _, o := range all {
				if o.c.ID == owner || o.c.DisplayName() == owner {
					net, v.NetworkOf = o.c, o.c.DisplayName()
				}
			}
		}
		for _, p := range net.PublishedPorts() {
			v.Ports = append(v.Ports, p.HostIP+":"+p.HostPort+"→"+p.Port)
		}
		sort.Strings(v.Ports)
		v.NetworkMode = net.HostConfig.NetworkMode
		for n := range net.NetworkSettings.Networks {
			v.Networks = append(v.Networks, n)
		}
		sort.Strings(v.Networks)
		for _, m := range c.Mounts {
			v.DockerSocket = v.DockerSocket || scan.DockerSocketMount(m.Type, m.Source, m.Destination)
		}
		snap.Containers = append(snap.Containers, v)
	}
	if nets, err := e.dc.Networks(ctx); err == nil {
		for _, n := range nets {
			snap.Networks = append(snap.Networks, model.NetworkView{Name: n.Name, Driver: n.Driver, Internal: n.Internal})
		}
		sort.Slice(snap.Networks, func(i, j int) bool { return snap.Networks[i].Name < snap.Networks[j].Name })
	} else {
		snap.Errors = append(snap.Errors, "list networks: "+err.Error())
	}
	used := map[string][]string{}
	refOf := map[string]string{}
	for _, x := range all {
		used[x.c.Image] = append(used[x.c.Image], x.c.DisplayName())
		refOf[x.c.Image] = x.c.Config.Image
	}
	var reclaim, total int64
	for _, im := range images {
		total += im.Size
		iv := model.ImageView{ID: im.ID, Tags: im.RepoTags, Created: time.Unix(im.Created, 0).UTC(), Size: im.Size, InUseBy: used[im.ID]}
		iv.Ref = refOf[im.ID]
		if iv.Ref == "" && len(im.RepoTags) > 0 {
			iv.Ref = im.RepoTags[0]
		}
		iv.Dangling = len(im.RepoTags) == 0 || im.RepoTags[0] == "<none>:<none>"
		if iv.Ref != "" {
			iv.Update = updateOf(iv.Ref, im.RepoDigests)
		}
		iv.Scan = scans[im.ID]
		if ii := imgCache[im.ID]; ii != nil {
			u := ii.Config.User
			iv.RunsAsRoot = u == "" || u == "0" || u == "root"
		}
		if len(iv.InUseBy) == 0 {
			reclaim += im.Size
		}
		snap.Images = append(snap.Images, iv)
	}
	sort.SliceStable(snap.Images, func(i, j int) bool {
		if (len(snap.Images[i].InUseBy) > 0) != (len(snap.Images[j].InUseBy) > 0) {
			return len(snap.Images[i].InUseBy) > 0
		}
		return snap.Images[i].Ref < snap.Images[j].Ref
	})
	snap.Host = model.HostView{Name: info.Name, EngineVersion: info.ServerVersion, APIVersion: ver.APIVersion, OS: info.OperatingSystem,
		Kernel: info.KernelVersion, Arch: info.Architecture, CPUs: info.NCPU, MemTotal: info.MemTotal, Containers: info.Containers,
		Running: info.ContainersRunning, Images: info.Images, StorageDriver: info.Driver, SecurityOpts: info.SecurityOptions,
		Reclaimable: reclaim, ImagesSize: total}
	e.st.View(func(s *store.State) { findings = append(findings, scan.AlertFindings(s.Alerts, snap)...) })

	// Persist caches and baselines.
	err = e.st.Update(func(s *store.State) {
		s.Updates = map[string]*model.UpdateStatus{} // only images still in use
		for _, r := range refs {
			if u := updates[r.ref]; u != nil {
				s.Updates[r.ref] = u
			}
		}
		if imagesErr == nil {
			inUse := map[string]bool{} // an image can be in use without being listed
			for _, r := range refs {
				inUse[r.id] = true
			}
			maps.DeleteFunc(s.ImageScans, func(id string, _ *model.ImageScan) bool { _, ok := imgByID[id]; return !ok && !inUse[id] })
		}
		// A container is often recreated under the same name, so its baseline is kept for a month.
		maps.DeleteFunc(s.Baselines, func(name string, b *store.Baseline) bool {
			_, ok := health[name]
			return !ok && now.Sub(b.LastScan) > 30*24*time.Hour
		})
		for i, x := range all {
			if rts[i].seen == nil {
				continue
			}
			name := x.c.DisplayName()
			bl := s.Baselines[name]
			if bl == nil || bl.Image != x.c.Image {
				bl = &store.Baseline{Image: x.c.Image, Processes: map[string]bool{}}
				s.Baselines[name] = bl
			}
			if bl.Scans < scan.LearningScans {
				for p := range rts[i].seen {
					bl.Processes[p] = true
				}
			}
			if !within(now, bl.LastScan, min(e.cfg.ScanInterval, 30*time.Minute)) {
				bl.Scans++
				bl.LastScan = now
			}
		}
	})
	if err != nil {
		snap.Errors = append(snap.Errors, "store: "+err.Error())
	}
	snap.Findings = dedupe(findings)
	return snap, nil
}

// commit merges first-seen/suppression state, scores and saves. It returns the findings still to be announced.
func (e *Engine) commit(ctx context.Context, snap *model.Snapshot) []model.Finding {
	var toNotify []model.Finding
	_ = e.st.Update(func(s *store.State) {
		live := map[string]bool{}
		for i := range snap.Findings {
			f := &snap.Findings[i]
			live[f.ID] = true
			if f.FirstSeen.IsZero() { // alerts bring their own
				f.FirstSeen = snap.ScannedAt
				if t, ok := s.FirstSeen[f.ID]; ok {
					f.FirstSeen = t
				}
			}
			s.FirstSeen[f.ID] = f.FirstSeen
			f.LastSeen = snap.ScannedAt
			if _, ok := s.Suppressed[f.ID]; ok {
				f.Suppressed = true
			}
			if !f.Suppressed && f.Severity.Rank() >= e.cfg.NotifyMinSev.Rank() && f.Rule != "runtime-alert" {
				if _, done := s.NotifiedIDs[f.ID]; !done {
					toNotify = append(toNotify, *f)
				}
			}
		}
		for id := range s.FirstSeen {
			if !live[id] {
				delete(s.FirstSeen, id)
				delete(s.NotifiedIDs, id) // re-notify if it comes back
			}
		}
		scan.Score(snap)
		counts := map[model.Severity]int{}
		for _, f := range snap.Findings {
			if !f.Suppressed {
				counts[f.Severity]++
			}
		}
		point := model.HistoryPoint{Time: snap.ScannedAt, Score: snap.Score, Counts: counts,
			Overdue: snap.Debt.Overdue, DebtDays: snap.Debt.DebtDays}
		if n := len(s.History); n > 0 && within(snap.ScannedAt, s.History[n-1].Time, e.cfg.ScanInterval) {
			point.Time = s.History[n-1].Time // an extra scan updates the current point
			s.History[n-1] = point
		} else {
			s.History = append(s.History, point)
		}
		s.Snapshot = snap
		s.ScanFailure = nil
	})
	if e.cfg.AfterCommit != nil {
		go e.cfg.AfterCommit(ctx)
	}
	return toNotify
}

// sendFindings announces findings and marks them as notified once a channel
// accepted the message; otherwise the next scan tries again.
func (e *Engine) sendFindings(ctx context.Context, snap *model.Snapshot, pending []model.Finding) {
	if len(pending) == 0 || e.notif == nil || !e.notif.Enabled() {
		return
	}
	e.sendMu.Lock() // a slow send can overlap the next scan; don't announce the same finding twice
	defer e.sendMu.Unlock()
	var fs []model.Finding
	e.st.View(func(s *store.State) {
		for _, f := range pending {
			if _, done := s.NotifiedIDs[f.ID]; !done {
				fs = append(fs, f)
			}
		}
	})
	if len(fs) == 0 {
		return
	}
	scan.SortFindings(fs)
	var b strings.Builder
	max := 8
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "…and %d more\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "• [%s] %s — %s\n", strings.ToUpper(string(f.Severity)), f.Title, f.Target)
	}
	title := fmt.Sprintf("Keelwatch [%s]: %d new issue(s), score %d (%s)", orHost(snap.Host.Name), len(fs), snap.Score, snap.Grade)
	if err := e.notif.Send(ctx, notify.Message{Title: title, Body: b.String(), Severity: string(fs[0].Severity), URL: e.cfg.BaseURL}); err != nil {
		e.log.Warn("notify failed", "err", err)
		if !errors.Is(err, notify.ErrPartial) {
			return
		}
	}
	_ = e.st.Update(func(s *store.State) {
		for _, f := range fs {
			if _, open := s.FirstSeen[f.ID]; open { // resolved meanwhile: announce it again if it returns
				s.NotifiedIDs[f.ID] = snap.ScannedAt
			}
		}
	})
}

// alertWindow covers ten minutes of alerts with the same container and title.
type alertWindow struct {
	start time.Time
	seen  map[string]bool // details already stored
}

// AddAlert stores a runtime alert and notifies if severe. Exact repeats within
// ten minutes are dropped, and only the first of a kind is announced.
func (e *Engine) AddAlert(ctx context.Context, a model.Alert) {
	key := a.Container + "|" + a.Title
	e.hmu.Lock()
	maps.DeleteFunc(e.lastAlert, func(_ string, w *alertWindow) bool { return time.Since(w.start) >= 10*time.Minute })
	w := e.lastAlert[key]
	first := w == nil
	if first {
		w = &alertWindow{time.Now(), map[string]bool{}}
		e.lastAlert[key] = w
	}
	if w.seen[a.Detail] || len(w.seen) >= 20 { // a noisy source must not push out other alerts
		e.hmu.Unlock()
		return
	}
	w.seen[a.Detail] = true
	e.hmu.Unlock()
	_ = e.st.Update(func(s *store.State) { s.Alerts = append(s.Alerts, a) })
	if first && a.Severity.Rank() >= e.cfg.NotifyMinSev.Rank() && e.notif != nil && e.notif.Enabled() {
		go func() {
			msg := notify.Message{Title: "Keelwatch runtime alert: " + a.Title, Body: a.Detail + "\nContainer: " + a.Container + "\nSource: " + a.Source,
				Severity: string(a.Severity), URL: e.cfg.BaseURL}
			if err := e.notif.Send(ctx, msg); err != nil {
				e.log.Warn("notify failed", "err", err)
			}
		}()
	}
}

// healthCmd returns a container's health-check command, asking Docker if no scan has seen it yet.
func (e *Engine) healthCmd(ctx context.Context, name, id string) string {
	e.hmu.RLock()
	hc, known := e.healthCmds[name]
	e.hmu.RUnlock()
	if known {
		return hc
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second) // other events are waiting
	defer cancel()
	c, err := e.dc.InspectContainer(ctx, id)
	if err != nil {
		return ""
	}
	hc = scan.HealthCmd(c)
	e.hmu.Lock()
	e.healthCmds[name] = hc
	e.hmu.Unlock()
	return hc
}

func (e *Engine) watchEvents(ctx context.Context) {
	backoff := time.Second
	var start time.Time
	var last int64     // time of the newest event seen, in ns
	var lost time.Time // when the previous stream ended
	for ctx.Err() == nil {
		since, seen := "", last
		if last > 0 {
			since = fmt.Sprintf("%d.%09d", last/1e9, last%1e9)
		} else if !lost.IsZero() {
			since = fmt.Sprint(lost.Unix())
		}
		connected := false
		opened := func() {
			connected, start = true, time.Now()
			if gap := time.Since(lost); !lost.IsZero() && gap >= time.Minute {
				// Docker only remembers recent events, and none from before its own restart.
				e.AddAlert(ctx, model.Alert{ID: model.MakeID("events-gap", lost.String(), ""), Time: e.now(), Severity: model.SevInfo, Source: "keelwatch",
					Title: fmt.Sprintf("Docker events were not watched for %d min", int(gap.Minutes())), Detail: "Keelwatch lost its connection to Docker. Commands run in containers during that time may be missing here."})
				e.Trigger()
			}
			lost = time.Time{}
		}
		err := e.dc.Events(ctx, since, opened, func(ev docker.Event) {
			if ev.TimeNano != 0 && ev.TimeNano <= seen {
				return // already handled before the reconnect
			}
			last = max(last, ev.TimeNano)
			backoff = time.Second
			act, _, _ := strings.Cut(ev.Action, ":")
			name := ev.Actor.Attributes["name"]
			health := map[string]string{}
			switch act {
			case "exec_start":
				health[name] = e.healthCmd(ctx, name, ev.Actor.ID)
			case "create": // the name may have had another health check before
				e.hmu.Lock()
				delete(e.healthCmds, name)
				e.hmu.Unlock()
			}
			if a := scan.EventAlert(ev, health); a != nil {
				e.AddAlert(ctx, *a)
			}
			switch act {
			case "start", "die", "destroy", "oom", "health_status", "create":
				e.Trigger()
			}
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			e.log.Warn("event stream ended", "err", err)
		}
		if connected {
			lost = time.Now()
			if lost.Sub(start) > time.Minute { // a proxy closing a quiet stream is not a failure
				backoff = time.Second
			}
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// within reports whether now is in the same scan interval as last. Docker events
// can start many scans per interval; the ticker may be slightly early.
func within(now, last time.Time, interval time.Duration) bool {
	d := now.Sub(last)
	return d >= 0 && d < interval*9/10
}

// retryAfter is how soon a failed registry check or CVE scan is tried again.
const retryAfter = time.Hour

// due reports whether a cached check should run again. checked is the time of the
// result, failed whether it is an error, failedAt the last failure since a good result.
func due(now, checked, failedAt time.Time, failed bool, ttl time.Duration) bool {
	retry := min(ttl, retryAfter)
	if failed {
		return now.Sub(checked) >= retry && now.Sub(failedAt) >= retry
	}
	return now.Sub(checked) >= ttl && now.Sub(failedAt) >= retry
}

// updateFailed is false for an answer that only lacks a local digest to compare with.
func updateFailed(u *model.UpdateStatus) bool {
	return u.Error != "" && (u.RemoteDigs == "" || u.NoTags)
}

// saveCVE stores a scan result. A failed scan does not replace a good one.
func (e *Engine) saveCVE(res *model.ImageScan, id string) {
	_ = e.st.Update(func(s *store.State) {
		if old := s.ImageScans[id]; res.Error != "" && old != nil && old.Error == "" {
			kept := *old // copy: snapshots share the old one
			kept.LastError, kept.FailedAt = res.Error, res.ScannedAt
			res = &kept
		}
		s.ImageScans[id] = res
	})
}

// scanImage scans the image that is running. After a pull its tag can already
// belong to a newer image, and then only the ID still finds it.
func (e *Engine) scanImage(ctx context.Context, j cveJob) *model.ImageScan {
	target := j.ref
	if im, err := e.dc.InspectImage(ctx, j.ref); err == nil && im.ID != j.id || docker.Gone(err) {
		target = j.id
	}
	res := e.cve.Scan(ctx, target, j.id)
	res.Ref = j.ref
	return res
}

func (e *Engine) enqueueCVE(ref, id string) {
	if _, loaded := e.queued.LoadOrStore(id, true); loaded {
		return
	}
	select {
	case e.cveQ <- cveJob{ref, id}:
	default:
		e.queued.Delete(id)
	}
}

func (e *Engine) cveWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-e.cveQ:
			e.log.Info("CVE scan", "image", j.ref)
			res := e.scanImage(ctx, j)
			if res.Error != "" {
				e.log.Warn("CVE scan failed", "image", j.ref, "err", res.Error)
			}
			e.saveCVE(res, j.id)
			e.queued.Delete(j.id)
			if len(e.cveQ) == 0 {
				e.Trigger()
			}
		}
	}
}

func dedupe(fs []model.Finding) []model.Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out
}

func parallel(n, workers int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func orHost(s string) string {
	if s == "" {
		return "docker"
	}
	return s
}
