package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	imageID     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageDigest = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?[a-z0-9]+(?:[._/-]+[a-z0-9]+)*@(sha256:[0-9a-f]{64})$`)
)

// Image is an image that is already on this computer.
type Image struct {
	id     string
	config imageConfig
}

type imageConfig struct {
	User       string
	Env        []string
	Entrypoint []string
	Cmd        []string
	WorkingDir string
	Volumes    map[string]struct{}

	ExposedPorts map[string]struct{}
}

// officialImage is where PiM publishes its image, tagged with the version.
const officialImage = "ghcr.io/miguel7293/pim:"

// ID is the identifier of the image in the engine.
func (i Image) ID() string { return i.id }

// TCPPorts returns the TCP ports that the image declares, in order.
func (i Image) TCPPorts() []int {
	var ports []int
	for declared := range i.config.ExposedPorts {
		number, protocol, _ := strings.Cut(declared, "/")
		if port, err := strconv.Atoi(number); err == nil && port > 0 && port < 1<<16 && (protocol == "" || protocol == "tcp") {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

// OfficialImage finds the local image of a version of PiM. The tag is only used
// to learn the ID, and the image is then opened by it. It never downloads.
func (e *Engine) OfficialImage(ctx context.Context, version string) (Image, error) {
	if !versionText.MatchString(version) || strings.Contains(version, "+") {
		return Image{}, errors.New("this version of PiM has no official image")
	}
	out, err := e.docker(ctx, "image", "inspect", "--format", "{{.Id}}", officialImage+version)
	if err != nil {
		return Image{}, err
	}
	return e.Image(ctx, strings.TrimSpace(string(out)))
}

// Image finds a local image by ID (sha256:...) or digest (name@sha256:...). A tag
// is refused because it can point to another image later. It never downloads.
func (e *Engine) Image(ctx context.Context, ref string) (Image, error) {
	digest := imageDigest.FindStringSubmatch(ref)
	if digest == nil && !imageID.MatchString(ref) {
		return Image{}, errors.New("the image must be given by digest or ID, not by tag")
	}
	raw, err := e.docker(ctx, "image", "inspect", ref)
	if err != nil {
		return Image{}, err
	}
	var list []struct {
		ID          string `json:"Id"`
		RepoDigests []string
		Config      imageConfig
	}
	if json.Unmarshal(raw, &list) != nil || len(list) != 1 {
		return Image{}, errors.New("the description of the image is not readable")
	}
	found := list[0]
	matches := found.ID == ref
	if digest != nil {
		matches = slices.ContainsFunc(found.RepoDigests, func(d string) bool {
			return strings.HasSuffix(d, "@"+digest[1])
		})
	}
	if !matches || !imageID.MatchString(found.ID) {
		return Image{}, errors.New("the engine returned a different image")
	}
	if err := checkUser(found.Config.User); err != nil {
		return Image{}, err
	}
	return Image{id: found.ID, config: found.Config}, nil
}

// checkUser accepts only a numeric user without privileges: a name is resolved
// with the passwd file of the image, which can map any name to uid 0.
func checkUser(user string) error {
	uid, gid, hasGID := strings.Cut(user, ":")
	if !unprivileged(uid) || (hasGID && !unprivileged(gid)) {
		return errors.New("the image must declare a numeric user other than root")
	}
	return nil
}

func unprivileged(id string) bool {
	n, err := strconv.ParseUint(id, 10, 31)
	return err == nil && n != 0
}
