// Package scanrun assembles the analysis pipeline the same way "pim scan"
// does, so the CLI and the local API produce the same results.
package scanrun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Miguel7293/PiM/internal/agents/attackgraph"
	"github.com/Miguel7293/PiM/internal/agents/osint"
	"github.com/Miguel7293/PiM/internal/agents/prioritize"
	"github.com/Miguel7293/PiM/internal/agents/reach"
	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/agents/verifier"
	"github.com/Miguel7293/PiM/internal/graph"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
)

// Reviewable lists the ATT&CK tactics whose transitions the attackgraph agent
// supports; coverage reports them as reviewed.
var Reviewable = []string{"TA0001", "TA0006", "TA0004", "TA0005", "TA0112", "TA0002", "TA0009", "TA0010", "TA0040"}

// ErrNoTarget means the target path does not exist.
var ErrNoTarget = errors.New("target does not exist")

// Sources are the local mirrors the collectors read.
type Sources interface {
	osint.Lookuper
	prioritize.Sources
}

// Option changes how a scan runs.
type Option func(*options)

type options struct{ noSource bool }

// WithoutSource keeps the scan from opening the source code of the target. The
// usage of npm findings is then unknown.
func WithoutSource() Option { return func(o *options) { o.noSource = true } }

// Pipeline returns the collectors, analyzer and verifier of a scan. A nil
// model makes the verifier rely on evidence only.
func Pipeline(src Sources, model models.Model, opts ...Option) orchestrator.Pipeline {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	usage := reach.New(OpenTarget)
	if o.noSource {
		usage = reach.New(nil)
	}
	return orchestrator.Pipeline{
		Collectors: []orchestrator.Agent{osint.New(src), usage, prioritize.New(src)},
		Analyzer:   attackgraph.New(),
		Verifier:   verifier.New(model),
		Paths: func(s *orchestrator.Scan) []graph.AttackPath {
			return attackgraph.Paths(s, attackgraph.DefaultMaxPaths, attackgraph.DefaultMaxLen)
		},
		Reviewable: Reviewable,
	}
}

// ResolveTarget makes target absolute and checks it is a directory with a
// manifest recon recognizes (recon.ManifestNames), or one of those files. The errors wrap ErrNoTarget
// or recon.ErrNoManifest and never include the path. UNC and device paths
// are refused with ErrNoTarget (see remotePath).
func ResolveTarget(target string) (string, error) {
	if target == "" || remotePath(target) {
		return "", ErrNoTarget
	}
	absolute, err := filepath.Abs(target)
	if err != nil || remotePath(absolute) {
		return "", ErrNoTarget
	}
	absolute, err = rejectLinkedComponents(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(absolute)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoTarget
	}
	if err != nil {
		return "", fmt.Errorf("inspect target: %w", ErrNoTarget)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("target must not be a symlink: %w", ErrNoTarget)
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("target manifest must be a regular file: %w", ErrNoTarget)
		}
		if slices.Contains(recon.ManifestNames(), filepath.Base(absolute)) {
			return absolute, nil
		}
		return "", recon.ErrNoManifest
	}
	for _, name := range recon.ManifestNames() {
		if info, err := os.Lstat(filepath.Join(absolute, name)); err == nil {
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("manifest must be a regular file: %w", recon.ErrNoManifest)
			}
			return absolute, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("inspect manifest: %w", recon.ErrNoManifest)
		}
	}
	return "", recon.ErrNoManifest
}

// rejectLinkedComponents resolves links without following remote targets.
func rejectLinkedComponents(absolute string) (string, error) {
	volume := filepath.VolumeName(absolute)
	current := volume + string(os.PathSeparator)
	parts := splitComponents(strings.TrimPrefix(absolute, volume))
	if len(parts) == 0 {
		return absolute, nil
	}
	links := 0
	finalLink := false
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		path := filepath.Join(current, part)
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("invalid target path component: %w", ErrNoTarget)
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
			if len(parts) > 0 && !info.IsDir() {
				return "", fmt.Errorf("invalid target path component: %w", ErrNoTarget)
			}
			current = path
			continue
		}
		if len(parts) == 0 {
			finalLink = true
		}
		links++
		if links > 40 {
			return "", fmt.Errorf("too many target path links: %w", ErrNoTarget)
		}
		dest, err := os.Readlink(path)
		if err != nil || invalidLinkDestination(dest) {
			return "", fmt.Errorf("invalid target path link: %w", ErrNoTarget)
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(current, dest)
		}
		if remotePath(dest) || !filepath.IsAbs(dest) {
			return "", fmt.Errorf("invalid target path link: %w", ErrNoTarget)
		}
		volume = filepath.VolumeName(dest)
		current = volume + string(os.PathSeparator)
		parts = append(splitComponents(strings.TrimPrefix(dest, volume)), parts...)
	}
	if finalLink {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("target path link is not allowed: %w", ErrNoTarget)
		}
	}
	return current, nil
}

func invalidLinkDestination(dest string) bool {
	volume := filepath.VolumeName(dest)
	return remotePath(dest) || (volume != "" && !filepath.IsAbs(dest)) ||
		(runtime.GOOS == "windows" && volume == "" && len(dest) > 0 && isSeparator(dest[0]))
}

func splitComponents(path string) []string {
	return strings.FieldsFunc(path, func(r rune) bool { return r == '/' || (os.PathSeparator == '\\' && r == '\\') })
}

// remotePath reports whether path is a UNC or device path (\\host\share,
// \\?\UNC\host\share, \\.\device, //host/share). Merely opening one makes
// Windows connect to the host over SMB and send the user's NTLM credentials,
// so these are refused before any file system call, on every platform.
func remotePath(path string) bool {
	if len(path) >= 2 && isSeparator(path[0]) && isSeparator(path[1]) {
		return true
	}
	volume := filepath.VolumeName(path)
	return len(volume) >= 2 && isSeparator(volume[0]) && isSeparator(volume[1])
}

func isSeparator(c byte) bool { return c == '\\' || c == '/' }

// reconAgent wraps recon so the structure scan reports events like any agent.
type reconAgent struct{}

func (reconAgent) Name() string { return "recon" }

func (reconAgent) Run(ctx context.Context, s *orchestrator.Scan) error {
	root, manifest, err := OpenTarget(s.Target)
	if err != nil {
		return err
	}
	defer root.Close()
	structure, err := recon.ScanRoot(ctx, root, manifest)
	if err != nil {
		return fmt.Errorf("scan target: %w", err)
	}
	s.Structure = structure
	return nil
}

// OpenTarget opens a target returned by ResolveTarget once, so every later
// read goes through the returned root: the folder itself, or the folder of a
// manifest, whose file name is then returned. The caller closes the root.
// Errors wrap ErrNoTarget and never include the path.
func OpenTarget(target string) (*os.Root, string, error) {
	if target == "" || remotePath(target) || !filepath.IsAbs(target) {
		return nil, "", ErrNoTarget
	}
	info, err := os.Lstat(target)
	if err != nil {
		return nil, "", fmt.Errorf("inspect target: %w", ErrNoTarget)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("target must not be a symlink: %w", ErrNoTarget)
	}
	dir, manifest := target, ""
	if !info.IsDir() {
		dir, manifest = filepath.Dir(target), filepath.Base(target)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", fmt.Errorf("open target: %w", ErrNoTarget)
	}
	// A folder swapped between the Lstat and the open would be followed by
	// OpenRoot; comparing identities refuses it.
	if info.IsDir() {
		opened, err := root.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			root.Close()
			return nil, "", fmt.Errorf("target changed while opening: %w", ErrNoTarget)
		}
	}
	return root, manifest, nil
}

// Run builds the structure graph of scan.Target and then runs the pipeline.
// scan.Findings must be set.
func Run(ctx context.Context, scan *orchestrator.Scan, src Sources, model models.Model, sink orchestrator.Sink, opts ...Option) error {
	if scan == nil || scan.Findings == nil {
		return errors.New("run scan: scan and findings set are required")
	}
	if err := orchestrator.RunSequential(ctx, scan, sink, reconAgent{}); err != nil {
		return fmt.Errorf("run scan: %w", err)
	}
	if err := Pipeline(src, model, opts...).Run(ctx, scan, sink); err != nil {
		return fmt.Errorf("run scan: %w", err)
	}
	return nil
}

// AI describes the model setup of a scan for display: Mode is "none",
// "local" or "cloud"; Provider names the runtime and is empty for "none".
type AI struct {
	Mode     string
	Provider string
}

// LoadModel reads a model configuration file and returns the verifier's
// model and how it runs. Keys are read with getenv only; nil reads none.
// Errors never quote the file's contents.
func LoadModel(path string, getenv func(string) string) (models.Model, AI, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, AI{}, errors.New("open model configuration")
	}
	defer file.Close()
	cfg, err := models.LoadConfig(file)
	if err != nil {
		return nil, AI{}, fmt.Errorf("model configuration: %w", err)
	}
	if getenv == nil {
		// models falls back to os.Getenv on nil, which must be opted into.
		getenv = func(string) string { return "" }
	}
	registry, err := models.NewRegistry(cfg, models.RegistryOptions{Getenv: getenv})
	if err != nil {
		return nil, AI{}, fmt.Errorf("model configuration: %w", err)
	}
	return registry.For("verifier"), describe(cfg, "verifier"), nil
}

// envKeyNames are the only keys a scan may take from the process
// environment when the encrypted store does not hold them.
var envKeyNames = map[string]bool{"ANTHROPIC_API_KEY": true, "OPENAI_API_KEY": true}

// IsEnvKeyName reports whether name is ANTHROPIC_API_KEY or OPENAI_API_KEY.
func IsEnvKeyName(name string) bool { return envKeyNames[name] }

// SecretGetter is the read side of secrets.Store.
type SecretGetter interface {
	Get(name string) (string, bool, error)
}

// KeyLookup returns a getenv for LoadModel that reads the encrypted store,
// and the environment only for the two names of IsEnvKeyName: a model
// configuration must not be able to send arbitrary process variables to a
// model endpoint. A stored key that cannot be decrypted yields "".
func KeyLookup(store SecretGetter) func(string) string {
	return func(name string) string {
		value, ok, err := store.Get(name)
		if ok {
			if err != nil {
				return ""
			}
			return value
		}
		if IsEnvKeyName(name) {
			return os.Getenv(name)
		}
		return ""
	}
}

func describe(cfg *models.Config, agent string) AI {
	chain, ok := cfg.Agents[agent]
	if !ok {
		chain = cfg.Agents[models.DefaultAgent]
	}
	if len(chain) == 0 {
		return AI{Mode: "none"}
	}
	switch cfg.Models[chain[0]].Provider {
	case models.ProviderOllama:
		return AI{Mode: "local", Provider: "Ollama"}
	case models.ProviderAnthropic:
		return AI{Mode: "cloud", Provider: "Anthropic"}
	case models.ProviderOpenAICompatible:
		return AI{Mode: "cloud", Provider: "OpenAI"}
	default:
		return AI{Mode: "cloud", Provider: cfg.Models[chain[0]].Provider}
	}
}
