package main

import (
	"bytes"
	"os"
	"sync"
)

type paramLearnCtxKey struct{}

type paramLearnMeta struct {
	host   string
	path   string
	params map[string][]string
}

type tlsErrWriter struct {
	app *App
}

func (w *tlsErrWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		if w.app != nil {
			w.app.getAdv().rollout.NoteTLSHandshakeFailure()
		}
	}
	_, _ = os.Stderr.Write(p)
	return len(p), nil
}

func advInjectHoneypot(a *App, b []byte, host string) ([]byte, string) {
	return a.injectHoneypotHTML(b, host)
}

type AdvancedModules struct {
	rollout *RolloutManager
	fps     *tlsFPStore
	secret  []byte
	prof    *ParamProfiler
	ring    *trafficRing
	cluster *ClusterManager
	cfip    *CFIPManager
	spiders *spiderCache

	precheckMu   sync.RWMutex
	lastPrecheck map[string]interface{}

	packInfosMu sync.RWMutex
	packInfos   []PackInfo
	packErrs    []string
}

func (a *App) getAdv() *AdvancedModules {
	a.advOnce.Do(func() {
		a.adv = &AdvancedModules{
			rollout: newRolloutManager(rolloutBaseDir()),
			fps:     newTLSFPStore(),
			secret:  a.loadOrCreateSecret(),
			prof:    newParamProfiler(""),
			ring:    newTrafficRing(),
			cluster: newClusterManager(),
			cfip:    newCFIPManager(dataFilePath("cf_ips.json")),
			spiders: newSpiderCache(),
		}
	})
	return a.adv
}

var (
	advDataDirOverride    = ""
	advRolloutDirOverride = ""
)

func dataFilePath(name string) string {
	dir := DataDir
	if advDataDirOverride != "" {
		dir = advDataDirOverride
	}
	return dir + "/" + name
}

func rolloutBaseDir() string {
	if advRolloutDirOverride != "" {
		return advRolloutDirOverride
	}
	return BackupDir + "/rollout"
}
