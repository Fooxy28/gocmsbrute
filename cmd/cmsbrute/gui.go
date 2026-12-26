package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lxn/walk"
)

var guiInitErr error

// runGUIMain builds the classic cmsBrutePass window (same captions and control set as the
// original Delphi form) plus an optional "Modern" strip. Returns 0 on normal exit.
func runGUIMain() int {
	cfg := DefaultConfig()
	if _, err := os.Stat("options.ini"); err == nil {
		_ = applyOptionsINI(cfg, "options.ini")
	}

	mw, err := walk.NewMainWindow()
	if err != nil {
		guiInitErr = err
		return 1
	}
	defer mw.Dispose()
	if font, err := walk.NewFont("Tahoma", 8, 0); err == nil {
		mw.SetFont(font)
	}
	mw.SetTitle("cmsBrutePass")
	mw.SetSize(walk.Size{Width: 820, Height: 700})

	setFont := func(w walk.Widget) {
		if f, err := walk.NewFont("Tahoma", 8, 0); err == nil {
			w.SetFont(f)
		}
	}
	emptyMargins := func(l *walk.BoxLayout) {
		l.SetMargins(walk.Margins{})
		l.SetSpacing(4)
	}
	newVBox := func(parent walk.Container) *walk.Composite {
		c, _ := walk.NewComposite(parent)
		l := walk.NewVBoxLayout()
		l.SetMargins(walk.Margins{})
		l.SetSpacing(4)
		c.SetLayout(l)
		return c
	}
	newHBox := func(parent walk.Container) *walk.Composite {
		c, _ := walk.NewComposite(parent)
		l := walk.NewHBoxLayout()
		emptyMargins(l)
		c.SetLayout(l)
		return c
	}
	mkLabel := func(parent walk.Container, text string) *walk.Label {
		l, _ := walk.NewLabel(parent)
		setFont(l)
		l.SetText(text)
		return l
	}
	mkEdit := func(parent walk.Container, text string, readOnly bool) *walk.LineEdit {
		e, _ := walk.NewLineEdit(parent)
		setFont(e)
		e.SetText(text)
		e.SetReadOnly(readOnly)
		return e
	}
	mkCheck := func(parent walk.Container, text string, checked bool) *walk.CheckBox {
		c, _ := walk.NewCheckBox(parent)
		setFont(c)
		c.SetText(text)
		c.SetChecked(checked)
		return c
	}
	mkButton := func(parent walk.Container, text string) *walk.PushButton {
		b, _ := walk.NewPushButton(parent)
		setFont(b)
		b.SetText(text)
		return b
	}
	mkField := func(parent walk.Container, label, text string, browse bool) *walk.LineEdit {
		comp := newVBox(parent)
		vb := comp.Layout().(*walk.BoxLayout)
		vb.SetSpacing(1)
		mkLabel(comp, label)
		row := newHBox(comp)
		hb := row.Layout().(*walk.BoxLayout)
		hb.SetSpacing(2)
		e := mkEdit(row, text, !browse)
		hb.SetStretchFactor(e, 1)
		if browse {
			btn := mkButton(row, "...")
			btn.SetMinMaxSize(walk.Size{Width: 28}, walk.Size{Width: 28})
			btn.Clicked().Attach(func() {
				dlg := new(walk.FileDialog)
				dlg.Title = "Pilih " + label
				dlg.FilePath = e.Text()
				dlg.Filter = "Text files (*.txt)|*.txt|All files (*.*)|*.*"
				if ok, _ := dlg.ShowOpen(mw); ok {
					e.SetText(dlg.FilePath)
				}
			})
		}
		return e
	}

	// ---------------------------------------------------------------- root layout
	root, _ := walk.NewComposite(mw)
	rootLayout := walk.NewVBoxLayout()
	rootLayout.SetMargins(walk.Margins{HNear: 8, VNear: 8, HFar: 8, VFar: 8})
	rootLayout.SetSpacing(5)
	root.SetLayout(rootLayout)
	mw.SetLayout(walk.NewVBoxLayout())
	mw.Layout().(*walk.BoxLayout).SetMargins(walk.Margins{})
	mw.Layout().(*walk.BoxLayout).SetSpacing(0)
	mw.Layout().(*walk.BoxLayout).SetStretchFactor(root, 1)

	// ---------------------------------------------------------------- top: two columns
	top := newHBox(root)
	top.Layout().(*walk.BoxLayout).SetSpacing(10)
	top.Layout().(*walk.BoxLayout).SetStretchFactor(top, 1)

	left := newVBox(top)
	left.SetMinMaxSize(walk.Size{Width: 300}, walk.Size{Width: 300})
	right := newVBox(top)
	top.Layout().(*walk.BoxLayout).SetStretchFactor(right, 1)

	linksLE := mkField(left, "Links file", cfg.LinksFile, true)
	readFromLE := mkField(left, "Read from line", strconv.Itoa(cfg.ReadFromLine), false)
	loginsLE := mkField(left, "Logins file", cfg.LoginsFile, true)
	passwordsLE := mkField(left, "Passwords file", cfg.PasswordsFile, true)

	bruteBox, _ := walk.NewGroupBox(left)
	setFont(bruteBox)
	bruteBox.SetTitle("Brute method")
	bruteV := walk.NewVBoxLayout()
	bruteV.SetMargins(walk.Margins{HNear: 6, VNear: 4, HFar: 6, VFar: 4})
	bruteV.SetSpacing(1)
	bruteBox.SetLayout(bruteV)
	bruteItems := []string{"Link->Login->Pass", "Login->Pass->Link", "Link->Login->Pass v2"}
	bruteRadios := make([]*walk.RadioButton, len(bruteItems))
	for i, txt := range bruteItems {
		rb, _ := walk.NewRadioButton(bruteBox)
		setFont(rb)
		rb.SetText(txt)
		if i == cfg.BruteMethod {
			rb.SetChecked(true)
		}
		bruteRadios[i] = rb
	}
	for i := range bruteRadios {
		idx := i
		bruteRadios[idx].Clicked().Attach(func() {
			for j, r := range bruteRadios {
				if j != idx {
					r.SetChecked(false)
				}
			}
			bruteRadios[idx].SetChecked(true)
		})
	}

	threadRow := newHBox(left)
	mkLabel(threadRow, "Thread count")
	threadLE := mkEdit(threadRow, strconv.Itoa(cfg.HostConcurrency), false)
	threadLE.SetMinMaxSize(walk.Size{Width: 70}, walk.Size{Width: 70})

	goodsLE := mkField(left, "Goods file", cfg.GoodsFile, true)
	badsLE := mkField(left, "Bads file", cfg.BadsFile, true)

	// right column ------------------------------------------------------------
	proxyTopRow := newHBox(right)
	useProxiesCB := mkCheck(proxyTopRow, "Use proxys", cfg.UseProxies)
	checkProxiesCB := mkCheck(proxyTopRow, "Check proxys", cfg.ProxyCheck)
	mkLabel(proxyTopRow, "Proxys count:")
	lProxiesCount := mkLabel(proxyTopRow, "-")
	lProxiesCount.SetMinMaxSize(walk.Size{Width: 50}, walk.Size{Width: 50})
	_ = checkProxiesCB

	proxiesLE := mkField(right, "Proxys file", cfg.ProxiesFile, true)
	proxyLinkLE := mkField(right, "Proxys list link", cfg.ProxyLink, false)

	proxyBtnRow := newHBox(right)
	proxyUpdateBtn := mkButton(proxyBtnRow, "Proxys update")
	proxyCheckLinkBtn := mkButton(proxyBtnRow, "...")
	proxyCheckLinkBtn.SetMinMaxSize(walk.Size{Width: 28}, walk.Size{Width: 28})
	proxyCheckLinkBtn.Clicked().Attach(func() {
		walk.MsgBox(mw, "Proxy checker", "URL health-check proxy: "+cfg.ProxyCheckerURL+
			"\nGunakan --proxy-checker lewat CLI untuk mengganti.", walk.MsgBoxIconInformation)
	})
	proxyUpdateCB := mkCheck(proxyBtnRow, "Proxy autoupdate", cfg.ProxyUpdate)
	mkLabel(proxyBtnRow, "Period (min.)")
	periodLE := mkEdit(proxyBtnRow, "5", false)
	periodLE.SetMinMaxSize(walk.Size{Width: 45}, walk.Size{Width: 45})
	periodLE.SetToolTipText("If the period is 0, then update when the number of proxies decreases below the number of threads")

	proxyBox, _ := walk.NewGroupBox(right)
	setFont(proxyBox)
	proxyBox.SetTitle("Proxy type")
	proxyH := walk.NewHBoxLayout()
	proxyH.SetMargins(walk.Margins{HNear: 6, VNear: 4, HFar: 6, VFar: 4})
	proxyH.SetSpacing(10)
	proxyBox.SetLayout(proxyH)
	proxyItems := []string{"http/https", "Socks4", "Socks5"}
	proxyRadios := make([]*walk.RadioButton, len(proxyItems))
	defaultProxy := 2
	switch cfg.ProxyType {
	case "0", "http", "http/https":
		defaultProxy = 0
	case "1", "socks4":
		defaultProxy = 1
	}
	for i, txt := range proxyItems {
		rb, _ := walk.NewRadioButton(proxyBox)
		setFont(rb)
		rb.SetText(txt)
		if i == defaultProxy {
			rb.SetChecked(true)
		}
		proxyRadios[i] = rb
	}
	for i := range proxyRadios {
		idx := i
		proxyRadios[idx].Clicked().Attach(func() {
			for j, r := range proxyRadios {
				if j != idx {
					r.SetChecked(false)
				}
			}
			proxyRadios[idx].SetChecked(true)
		})
	}

	dbRow := newHBox(right)
	mkLabel(dbRow, "Database")
	dbCB := mkCheck(dbRow, "", cfg.DBCheck)
	mkLabel(dbRow, "Script")
	dbScriptLE := mkEdit(dbRow, cfg.DBLink, false)
	dbRow.Layout().(*walk.BoxLayout).SetStretchFactor(dbScriptLE, 1)
	mkLabel(dbRow, "Key")
	dbKeyLE := mkEdit(dbRow, cfg.DBKey, false)
	dbKeyLE.SetMinMaxSize(walk.Size{Width: 90}, walk.Size{Width: 90})

	modRow := newHBox(right)
	mkLabel(modRow, "Modules")
	cbWPAuthor := mkCheck(modRow, "Get admin login", cfg.WPAuthor)
	badOnErrorCB := mkCheck(modRow, "Bad on siteError", cfg.BadOnError)

	modsComp, _ := walk.NewComposite(right)
	modsGrid := walk.NewGridLayout()
	modsGrid.SetMargins(walk.Margins{})
	modsGrid.SetSpacing(4)
	modsComp.SetLayout(modsGrid)
	inSet := func(name string) bool {
		for _, e := range cfg.EnabledCMS {
			if canonicalCMS(e) == name {
				return true
			}
		}
		return false
	}
	moduleDefs := []struct {
		text string
		name string
	}{
		{"Joomla", "joomla"}, {"MODX", "modx"}, {"FTP", "ftp"}, {"DLE", "dle"},
		{"Drupal", "drupal"}, {"Opencart", "opencart"}, {"ISP", "isp"}, {"Magento", "magento"},
		{"Wordpress", "wordpress"}, {"Bitrix", "bitrix"},
	}
	moduleCBs := map[string]*walk.CheckBox{}
	for i, md := range moduleDefs {
		cb := mkCheck(modsComp, md.text, inSet(md.name))
		_ = modsGrid.SetRange(cb, walk.Rectangle{X: i % 4, Y: i / 4, Width: 1, Height: 1})
		moduleCBs[md.name] = cb
	}
	spacerLbl := mkLabel(modsComp, "")
	_ = modsGrid.SetRange(spacerLbl, walk.Rectangle{X: 2, Y: 2, Width: 2, Height: 1})

	// ---------------------------------------------------------------- stats grid
	statsComp, _ := walk.NewComposite(root)
	statsGrid := walk.NewGridLayout()
	statsGrid.SetMargins(walk.Margins{})
	statsGrid.SetSpacing(3)
	statsComp.SetLayout(statsGrid)
	statRow := 0
	statCol := 0
	addStat := func(label string) *walk.Label {
		l := mkLabel(statsComp, label)
		_ = statsGrid.SetRange(l, walk.Rectangle{X: statCol, Y: statRow, Width: 1, Height: 1})
		statCol++
		v := mkLabel(statsComp, "-")
		v.SetMinMaxSize(walk.Size{Width: 55}, walk.Size{Width: 55})
		_ = statsGrid.SetRange(v, walk.Rectangle{X: statCol, Y: statRow, Width: 1, Height: 1})
		statCol++
		if statCol >= 8 {
			statCol = 0
			statRow++
		}
		return v
	}
	lPassed := addStat("Time passed:")
	lLeft := addStat("Time left:")
	lChecked := addStat("Links checked:")
	lLinksCount := addStat("Links count:")
	lGood := addStat("Goods:")
	lBad := addStat("Bads:")
	lQueue := addStat("Links queue:")
	_ = addStat("Proxys count:")
	lAdmin := addStat("Admin logins:")
	lCheckCount := addStat("Check count:")
	lProxyCheckCount := addStat("Proxy check count:")
	lBlocked := addStat("Hosts blocked:")

	// ---------------------------------------------------------------- actions & progress
	actionRow := newHBox(root)
	runBtn := mkButton(actionRow, "Run")
	pauseBtn := mkButton(actionRow, "Pause")
	stopBtn := mkButton(actionRow, "Stop")
	logCB := mkCheck(actionRow, "Log", cfg.LogEnabled)
	testInetCB := mkCheck(actionRow, "Test inet", false)
	_ = testInetCB
	pauseBtn.SetEnabled(false)
	stopBtn.SetEnabled(false)

	progress, _ := walk.NewProgressBar(root)
	progress.SetRange(0, 100)

	// ---------------------------------------------------------------- modern group
	modernBox, _ := walk.NewGroupBox(root)
	setFont(modernBox)
	modernBox.SetTitle("Modern (optional)")
	modernGrid := walk.NewGridLayout()
	modernGrid.SetMargins(walk.Margins{HNear: 8, VNear: 4, HFar: 8, VFar: 6})
	modernGrid.SetSpacing(5)
	modernBox.SetLayout(modernGrid)

	mkStat := func(text string, col int) *walk.Label {
		l, _ := walk.NewLabel(modernBox)
		setFont(l)
		l.SetText(text)
		_ = modernGrid.SetRange(l, walk.Rectangle{X: col, Y: 0, Width: 1, Height: 1})
		return l
	}
	_ = mkStat("Host conc", 0)
	hostLE, _ := walk.NewLineEdit(modernBox)
	setFont(hostLE)
	hostLE.SetText(strconv.Itoa(cfg.HostConcurrency))
	_ = modernGrid.SetRange(hostLE, walk.Rectangle{X: 1, Y: 0, Width: 1, Height: 1})
	_ = mkStat("Rate/s", 2)
	rateLE, _ := walk.NewLineEdit(modernBox)
	setFont(rateLE)
	rateLE.SetText("0")
	_ = modernGrid.SetRange(rateLE, walk.Rectangle{X: 3, Y: 0, Width: 1, Height: 1})
	browserCB, _ := walk.NewCheckBox(modernBox)
	setFont(browserCB)
	browserCB.SetText("Browser fallback")
	browserCB.SetChecked(cfg.Browser != "off")
	_ = modernGrid.SetRange(browserCB, walk.Rectangle{X: 4, Y: 0, Width: 1, Height: 1})
	antiCB, _ := walk.NewCheckBox(modernBox)
	setFont(antiCB)
	antiCB.SetText("Anti-Captcha")
	_ = modernGrid.SetRange(antiCB, walk.Rectangle{X: 5, Y: 0, Width: 1, Height: 1})

	capLbl := mkLabel(modernBox, "Captcha key")
	_ = modernGrid.SetRange(capLbl, walk.Rectangle{X: 0, Y: 1, Width: 1, Height: 1})
	captchaLE, _ := walk.NewLineEdit(modernBox)
	setFont(captchaLE)
	captchaLE.SetText(cfg.CaptchaAPIKey)
	_ = modernGrid.SetRange(captchaLE, walk.Rectangle{X: 1, Y: 1, Width: 2, Height: 1})
	totpLbl := mkLabel(modernBox, "TOTP secret")
	_ = modernGrid.SetRange(totpLbl, walk.Rectangle{X: 3, Y: 1, Width: 1, Height: 1})
	totpLE, _ := walk.NewLineEdit(modernBox)
	setFont(totpLE)
	totpLE.SetText(cfg.TOTPSecret)
	_ = modernGrid.SetRange(totpLE, walk.Rectangle{X: 4, Y: 1, Width: 2, Height: 1})
	for _, col := range []int{1, 2, 4, 5} {
		_ = modernGrid.SetColumnStretchFactor(col, 1)
	}

	// ---------------------------------------------------------------- engine state
	var (
		eng     *Engine
		cancel  context.CancelFunc
		running bool
		paused  bool
	)

	activeBrute := func() int {
		for i, r := range bruteRadios {
			if r.Checked() {
				return i
			}
		}
		return 0
	}
	activeProxy := func() string {
		for i, r := range proxyRadios {
			if r.Checked() {
				return strconv.Itoa(i)
			}
		}
		return "2"
	}

	applyStats := func() {
		if eng == nil {
			return
		}
		s := eng.Stats()
		el := time.Since(s.Started)
		lPassed.SetText(fmt.Sprintf("%02d:%02d", int(el.Minutes()), int(el.Seconds())%60))
		lGood.SetText(strconv.FormatInt(s.Good, 10))
		lBad.SetText(strconv.FormatInt(s.Bad, 10))
		lChecked.SetText(strconv.Itoa(s.LinksChecked))
		lQueue.SetText(strconv.Itoa(s.LinksQueue))
		lLinksCount.SetText(strconv.Itoa(s.HostsTotal))
		lProxiesCount.SetText(strconv.Itoa(s.ProxiesCount))
		lCheckCount.SetText(strconv.FormatInt(s.CheckCount, 10))
		lProxyCheckCount.SetText(strconv.Itoa(s.ProxyCheckCnt))
		lAdmin.SetText(strconv.Itoa(s.AdminLogins))
		lBlocked.SetText(strconv.Itoa(s.HostsBlocked))
		pct := 0
		if s.HostsTotal > 0 {
			pct = s.HostsDone * 100 / s.HostsTotal
		}
		progress.SetValue(pct)
		if running {
			lLeft.SetText("-")
		}
	}

	startRun := func() {
		if running {
			return
		}
		c := DefaultConfig()
		c.LinksFile = linksLE.Text()
		c.LoginsFile = loginsLE.Text()
		c.PasswordsFile = passwordsLE.Text()
		c.ProxiesFile = proxiesLE.Text()
		c.GoodsFile = goodsLE.Text()
		c.BadsFile = badsLE.Text()
		c.ProxyLink = proxyLinkLE.Text()
		c.WPAuthor = cbWPAuthor.Checked()
		c.BruteMethod = activeBrute()
		c.HostConcurrency = 0
		if n, err := strconv.Atoi(strings.TrimSpace(threadLE.Text())); err == nil && n > 0 {
			c.HostConcurrency = n
		}
		if c.HostConcurrency == 0 {
			c.HostConcurrency = 4
		}
		c.ReadFromLine = 1
		if n, err := strconv.Atoi(strings.TrimSpace(readFromLE.Text())); err == nil && n > 0 {
			c.ReadFromLine = n
		}
		c.LogEnabled = logCB.Checked()
		c.BadOnError = badOnErrorCB.Checked()
		c.ProxyUpdate = proxyUpdateCB.Checked()
		c.UseProxies = useProxiesCB.Checked()
		c.ProxyCheck = checkProxiesCB.Checked()
		c.ProxyType = activeProxy()
		c.DBCheck = dbCB.Checked()
		c.DBLink = strings.TrimSpace(dbScriptLE.Text())
		c.DBKey = strings.TrimSpace(dbKeyLE.Text())
		c.EnabledCMS = []string{}
		for _, name := range []string{"joomla", "drupal", "wordpress", "modx", "opencart", "bitrix", "ftp", "isp", "dle", "magento"} {
			if cb, ok := moduleCBs[name]; ok && cb.Checked() {
				c.EnabledCMS = append(c.EnabledCMS, name)
			}
		}
		// modern group
		if n, err := strconv.Atoi(strings.TrimSpace(hostLE.Text())); err == nil && n > 0 {
			c.HostConcurrency = n
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(rateLE.Text()), 64); err == nil && f >= 0 {
			c.Rate = f
		}
		if browserCB.Checked() {
			c.Browser = "auto"
		} else {
			c.Browser = "off"
		}
		key := strings.TrimSpace(captchaLE.Text())
		if key != "" {
			if antiCB.Checked() {
				c.CaptchaProvider = "anticaptcha"
			} else {
				c.CaptchaProvider = "2captcha"
			}
			c.CaptchaAPIKey = key
		}
		c.TOTPSecret = strings.TrimSpace(totpLE.Text())
		c.GlobalConcurrency = c.HostConcurrency * 8
		if c.GlobalConcurrency < 100 {
			c.GlobalConcurrency = 100
		}
		if errs := validateConfig(c); len(errs) > 0 {
			walk.MsgBox(mw, "cmsBrutePass", strings.Join(errs, "\n"), walk.MsgBoxIconWarning)
			return
		}
		eng = NewEngine(c)
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		running = true
		paused = false
		pauseBtn.SetText("Pause")
		pauseBtn.SetEnabled(true)
		stopBtn.SetEnabled(true)
		runBtn.SetEnabled(false)
		go func() {
			_ = eng.Run(ctx)
			mw.Synchronize(func() {
				running = false
				runBtn.SetEnabled(true)
				pauseBtn.SetEnabled(false)
				stopBtn.SetEnabled(false)
				applyStats()
			})
		}()
	}

	runBtn.Clicked().Attach(startRun)
	pauseBtn.Clicked().Attach(func() {
		if eng == nil || !running {
			return
		}
		if paused {
			eng.Resume()
			paused = false
			pauseBtn.SetText("Pause")
		} else {
			eng.Pause()
			paused = true
			pauseBtn.SetText("Resume")
		}
	})
	stopBtn.Clicked().Attach(func() {
		if eng != nil && running {
			eng.Stop()
			if cancel != nil {
				cancel()
			}
		}
	})
	proxyUpdateBtn.Clicked().Attach(func() {
		link := strings.TrimSpace(proxyLinkLE.Text())
		dest := strings.TrimSpace(proxiesLE.Text())
		if link == "" || dest == "" {
			return
		}
		go func() {
			cl := plainHTTP()
			resp, err := cl.Get(link)
			if err == nil {
				defer resp.Body.Close()
				buf := make([]byte, 0, 1<<20)
				tmp := make([]byte, 32*1024)
				for {
					n, e := resp.Body.Read(tmp)
					if n > 0 {
						buf = append(buf, tmp[:n]...)
					}
					if e != nil {
						break
					}
				}
				_ = os.WriteFile(dest, buf, 0o644)
				count := len(strings.Split(strings.TrimSpace(string(buf)), "\n"))
				mw.Synchronize(func() { lProxiesCount.SetText(strconv.Itoa(count)) })
			}
		}()
	})

	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			mw.Synchronize(applyStats)
		}
	}()

	if lines := readLines(cfg.ProxiesFile); len(lines) > 0 {
		lProxiesCount.SetText(strconv.Itoa(len(lines)))
	}
	if lines := readLines(cfg.LinksFile); len(lines) > 0 {
		lLinksCount.SetText(strconv.Itoa(len(lines)))
	}

	mw.Show()
	mw.Run()
	return 0
}
