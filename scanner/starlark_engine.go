package scanner

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"go.starlark.net/starlark"
)

type StarlarkPlugin struct {
	Name      string
	Thread    *starlark.Thread
	ProcessFn starlark.Callable
	ErrorFn   starlark.Callable
}

type StarlarkEngine struct {
	plugins  []StarlarkPlugin
	mu       sync.Mutex
	failures []string
}

// LoadPlugins reads an entire directory and instantiates all .star scripts.
func LoadPlugins(pluginDir string) (*StarlarkEngine, error) {
	if _, err := os.Stat(pluginDir); os.IsNotExist(err) {
		return nil, fmt.Errorf("plugin directory %s does not exist", pluginDir)
	}

	engine := &StarlarkEngine{}

	err := filepath.Walk(pluginDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".star") {
			plugin, err := loadSinglePlugin(path, info.Name())
			if err != nil {
				return fmt.Errorf("load plugin %s: %w", info.Name(), err)
			} else {
				engine.plugins = append(engine.plugins, *plugin)
				log.Printf("[+] Loaded Plugin: %s", info.Name())
			}
		}
		return nil
	})

	return engine, err
}

func loadSinglePlugin(scriptPath, name string) (*StarlarkPlugin, error) {
	thread := &starlark.Thread{
		Name: name,
		Print: func(_ *starlark.Thread, msg string) {
			log.Printf("[PLUGIN:%s] %s", name, msg)
		},
	}

	thread.SetMaxExecutionSteps(100000)
	globals, err := starlark.ExecFile(thread, scriptPath, nil, nil)
	if err != nil {
		return nil, err
	}

	p := &StarlarkPlugin{
		Name:   name,
		Thread: thread,
	}

	if processVal, ok := globals["process_packet"]; ok {
		if fn, isCallable := processVal.(starlark.Callable); isCallable {
			p.ProcessFn = fn
		}
	}

	if errVal, ok := globals["on_malformed_packet"]; ok {
		if fn, isCallable := errVal.(starlark.Callable); isCallable {
			p.ErrorFn = fn
		}
	}

	return p, nil
}

func (se *StarlarkEngine) EvalPassiveHost(host PassiveHost) {
	se.mu.Lock()
	defer se.mu.Unlock()
	if len(se.plugins) == 0 {
		return
	}

	dict := starlark.NewDict(4)
	dict.SetKey(starlark.String("ip"), starlark.String(host.IP))
	dict.SetKey(starlark.String("mac"), starlark.String(host.MAC))
	dict.SetKey(starlark.String("os"), starlark.String(host.InferredOS))

	protocolsList := starlark.NewList(nil)
	for _, p := range host.L7Protocols {
		protocolsList.Append(starlark.String(p))
	}
	dict.SetKey(starlark.String("protocols"), protocolsList)

	hostnamesList := starlark.NewList(nil)
	for _, h := range host.Hostnames {
		hostnamesList.Append(starlark.String(h))
	}
	dict.SetKey(starlark.String("hostnames"), hostnamesList)

	args := starlark.Tuple{dict}

	for _, p := range se.plugins {
		if p.ProcessFn != nil {
			if _, err := starlark.Call(pluginThread(p.Name), p.ProcessFn, args, nil); err != nil {
				se.recordError(p.Name, err)
			}
		}
	}
}

func (se *StarlarkEngine) EvalMalformed(ip string, mac string, errorReason string) {
	se.mu.Lock()
	defer se.mu.Unlock()
	if len(se.plugins) == 0 {
		return
	}

	dict := starlark.NewDict(2)
	dict.SetKey(starlark.String("ip"), starlark.String(ip))
	if mac != "" {
		dict.SetKey(starlark.String("mac"), starlark.String(mac))
	}

	args := starlark.Tuple{dict, starlark.String(errorReason)}

	for _, p := range se.plugins {
		if p.ErrorFn != nil {
			if _, err := starlark.Call(pluginThread(p.Name), p.ErrorFn, args, nil); err != nil {
				se.recordError(p.Name, err)
			}
		}
	}
}

func pluginThread(name string) *starlark.Thread {
	t := &starlark.Thread{Name: name, Print: func(_ *starlark.Thread, msg string) { log.Printf("[PLUGIN:%s] %s", name, msg) }}
	t.SetMaxExecutionSteps(100000)
	return t
}
func (se *StarlarkEngine) recordError(name string, err error) {
	if len(se.failures) < 100 {
		se.failures = append(se.failures, fmt.Sprintf("%s: %v", name, err))
	}
}
func (se *StarlarkEngine) Errors() []string {
	se.mu.Lock()
	defer se.mu.Unlock()
	return append([]string{}, se.failures...)
}
