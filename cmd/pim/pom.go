package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/store"
)

const pomUsage = `Uso: pim pom <subcomando>   (el catalogo de comprobaciones esta vacio: "run" aun no tiene ninguna que ejecutar)
  enable RUTA [--lang es|en] [--by NOMBRE] [--db PATH]
      muestra el texto de autorizacion y pide escribir el nombre del proyecto;
      necesita una terminal interactiva
  disable RUTA [--by NOMBRE] [--db PATH]
      desactiva PoM y anula las autorizaciones del proyecto
  authorize RUTA --image sha256:DIGEST --finding ID[,ID] --route /CAMINO [--ttl 24h] [--by NOMBRE] [--db PATH]
      autoriza hallazgos npm en uso del ultimo escaneo guardado; 168h como maximo
  revoke RUTA ID [--by NOMBRE] [--db PATH]
  status RUTA [--db PATH]
  log [RUTA] [--db PATH]
      muestra el registro y verifica su cadena
  run RUTA --image sha256:ID --finding ID --route /CAMINO --manifest /RUTA/node_modules/PAQUETE/package.json
      [--port N] [--client-image sha256:ID] [--db PATH]
      comprueba un hallazgo autorizado en una copia desechable y aislada, con Docker;
      --image es el ID local de la imagen y debe ser el mismo que se autorizo:
        docker image inspect --format "{{.Id}}" NOMBRE
      --manifest es la ruta dentro de la imagen; --port, si la imagen no declara un solo puerto TCP
      --client-image es el ID local de una imagen de PiM; por defecto, la oficial de esta version
  stop [EJECUCION] [--db PATH]
      detiene una ejecucion, o todas, y elimina sus contenedores
El proyecto debe tener un escaneo guardado, hecho desde "pim serve".`

// The permission is decided when a run starts, not while it lasts.
const pomStillRunning = "Una ejecucion que ya empezo no se detiene por esto: usa \"pim pom stop\"."

var pomReasons = map[authz.Reason]string{
	authz.InvalidProject:       "proyecto no valido",
	authz.InvalidActor:         "nombre de quien autoriza no valido (--by)",
	authz.InvalidImage:         "la imagen debe indicarse por su digest: sha256: y 64 digitos hexadecimales en minuscula; una etiqueta no vale",
	authz.InvalidFinding:       "ID de hallazgo ausente o no valido",
	authz.InvalidRoute:         "la ruta debe ser solo un camino que empiece por /, sin esquema, host, //, \\, parametros ni caracteres de control",
	authz.InvalidTTL:           "la duracion debe ser mayor que 0 y de 168h (7 dias) como maximo",
	authz.InvalidLanguage:      "idioma desconocido",
	authz.UnknownProject:       "el proyecto no tiene escaneos guardados; analizalo antes desde \"pim serve\"",
	authz.NotInteractive:       "la activacion exige una terminal interactiva",
	authz.ConfirmationMismatch: "el nombre escrito no coincide con el del proyecto; PoM no se activo",
	authz.NoScan:               "el proyecto no tiene ningun escaneo guardado completo; analizalo antes desde \"pim serve\"",
	authz.ScanUnreadable:       "no se pudo leer el ultimo escaneo guardado",
	authz.FindingNotInScan:     "un hallazgo no esta en el ultimo escaneo guardado del proyecto",
	authz.FindingNotEligible:   "solo se autorizan hallazgos npm con uso function_used o package_used",
	authz.UnknownAuthorization: "no existe esa autorizacion en el proyecto, o ya esta anulada",
	authz.NotEnabled:           "PoM no esta activado en este proyecto",
	authz.ClockBehind:          "el reloj del equipo esta atrasado respecto al registro",
	authz.LogBroken:            "el registro esta roto y todo queda denegado; revisalo con \"pim pom log\"",
	authz.InvalidRun:           "identificador de ejecucion no valido",
	authz.InvalidResult:        "resultado no valido",
	authz.InternalError:        "error interno",
	authz.NotAuthorized:        "el proyecto no tiene ninguna autorizacion vigente",
	authz.ImageMismatch:        "ninguna autorizacion es para esta imagen; se compara el ID local, que puede no ser el digest del registro. Para verlo: docker image inspect --format \"{{.Id}}\" NOMBRE",
	authz.FindingMismatch:      "ninguna autorizacion de esta imagen incluye el hallazgo",
	authz.RouteMismatch:        "ninguna autorizacion de este hallazgo es para esta ruta",
	authz.Expired:              "la autorizacion caduco",
}

func pomError(err error) error {
	var denied *authz.DeniedError
	if !errors.As(err, &denied) {
		return err
	}
	text := pomReasons[denied.Reason]
	if text == "" {
		text = string(denied.Reason)
	}
	if denied.Err != nil {
		return fmt.Errorf("rechazado: %s: %w", text, denied.Err)
	}
	return fmt.Errorf("rechazado: %s", text)
}

// pomCommand manages PoM permissions. interactive says whether a person is at
// a terminal; enable refuses to continue without one.
func pomCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, interactive bool) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, pomUsage)
		return fmt.Errorf("%w: falta subcomando pom", errUsage)
	}
	command, rest := args[0], args[1:]
	if command == "help" {
		_, err := fmt.Fprintln(stdout, pomUsage)
		return err
	}
	// How many arguments each subcommand takes, at least and at most.
	limits, ok := map[string][2]int{"enable": {1, 1}, "disable": {1, 1}, "authorize": {1, 1}, "revoke": {2, 2}, "status": {1, 1}, "log": {0, 1}, "run": {1, 1}, "stop": {0, 1}}[command]
	if !ok {
		fmt.Fprintln(stderr, pomUsage)
		return fmt.Errorf("%w: subcomando pom desconocido", errUsage)
	}
	f := flags("pom "+command, stderr)
	f.Usage = func() { fmt.Fprintln(stderr, pomUsage) }
	db := f.String("db", "", "ruta de la base")
	var by, lang, image, finding, route string
	var ttl time.Duration
	var running pomRunFlags
	if command != "status" && command != "log" && command != "run" && command != "stop" {
		f.StringVar(&by, "by", "", "quien autoriza")
	}
	switch command {
	case "enable":
		f.StringVar(&lang, "lang", "es", "idioma del texto: es o en")
	case "run":
		running.define(f)
	case "authorize":
		f.StringVar(&image, "image", "", "digest de la imagen")
		f.StringVar(&finding, "finding", "", "ID de los hallazgos")
		f.StringVar(&route, "route", "", "ruta HTTP")
		f.DurationVar(&ttl, "ttl", authz.DefaultTTL, "duracion")
	}
	// The standard flag parser stops at the first positional argument.
	var positional []string
	for {
		if err := f.Parse(rest); err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		if f.NArg() == 0 {
			break
		}
		positional = append(positional, f.Arg(0))
		rest = f.Args()[1:]
	}
	if len(positional) < limits[0] || len(positional) > limits[1] {
		return fmt.Errorf("%w: argumentos de pom %s invalidos", errUsage, command)
	}
	if command == "enable" {
		if _, ok := authz.LegalText(lang); !ok {
			return fmt.Errorf("%w: idioma desconocido: %s", errUsage, lang)
		}
	}
	projectID := ""
	if len(positional) > 0 && command != "stop" {
		var err error
		if projectID, err = pomProjectID(positional[0], command == "enable" || command == "authorize" || command == "run"); err != nil {
			return err
		}
	}
	if by == "" {
		if u, err := user.Current(); err == nil {
			by = u.Username
		}
	}
	s, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer s.Close()
	a := authz.New(s, nil)
	switch command {
	case "enable":
		return pomEnable(ctx, s, a, projectID, by, lang, stdin, stdout, interactive)
	case "disable":
		if err := a.Disable(ctx, projectID, by); err != nil {
			return pomError(err)
		}
		_, err = fmt.Fprintln(stdout, "PoM desactivado; las autorizaciones del proyecto quedan anuladas.\n"+pomStillRunning)
	case "authorize":
		var ids []string
		for id := range strings.SplitSeq(finding, ",") {
			ids = append(ids, strings.TrimSpace(id))
		}
		g, denied := a.Authorize(ctx, authz.GrantRequest{ProjectID: projectID, AuthorizedBy: by, ImageDigest: image, FindingIDs: ids, Route: route, TTL: ttl})
		if denied != nil {
			return pomError(denied)
		}
		pomPrintAuthorization(stdout, g, g.IssuedAt)
		_, err = fmt.Fprintln(stdout, "Autorizacion guardada. No se ha ejecutado nada.")
	case "revoke":
		if err := a.Revoke(ctx, projectID, by, positional[1]); err != nil {
			return pomError(err)
		}
		_, err = fmt.Fprintln(stdout, "Autorizacion anulada.\n"+pomStillRunning)
	case "status":
		return pomStatus(ctx, a, projectID, stdout)
	case "run":
		return pomRun(ctx, s, projectID, by, running, stdout)
	case "stop":
		return pomStop(ctx, s, by, strings.Join(positional, ""), stdout)
	case "log":
		return pomLog(ctx, a, projectID, stdout)
	}
	return err
}

// pomProjectID returns the ID the saved scans of target use. When the folder
// must not exist, permissions of a deleted project can still be withdrawn.
func pomProjectID(target string, mustExist bool) (string, error) {
	resolved, err := scanrun.ResolveTarget(target)
	if err != nil {
		if mustExist {
			return "", fmt.Errorf("resolver proyecto: %w", err)
		}
		if resolved, err = filepath.Abs(target); err != nil {
			return "", fmt.Errorf("resolver proyecto: %w", err)
		}
	}
	return scans.ProjectID(resolved), nil
}

func pomEnable(ctx context.Context, s *store.SQLiteStore, a *authz.Authorizer, projectID, by, lang string, stdin io.Reader, stdout io.Writer, interactive bool) error {
	if !interactive {
		return pomError(a.Reject(ctx, projectID, by, authz.ActionEnable, authz.NotInteractive))
	}
	project, ok, err := s.Project(ctx, projectID)
	if err != nil {
		return err
	}
	if !ok {
		return pomError(a.Reject(ctx, projectID, by, authz.ActionEnable, authz.UnknownProject))
	}
	text, _ := authz.LegalText(lang)
	prompt := "Proyecto: %s\nQuien autoriza: %s\nEscribe el nombre del proyecto para aceptar: "
	if lang == "en" {
		prompt = "Project: %s\nAuthorized by: %s\nType the name of the project to accept: "
	}
	if _, err := fmt.Fprintf(stdout, "%s\n"+prompt, text, printable(project.Name), printable(by)); err != nil {
		return err
	}
	typed, err := readLine(ctx, stdin)
	if err != nil {
		return err
	}
	if err := a.Enable(ctx, projectID, by, typed, lang); err != nil {
		return pomError(err)
	}
	_, err = fmt.Fprintln(stdout, "PoM activado en este proyecto. No se ha ejecutado nada.")
	return err
}

// readLine reads one line and gives up when ctx ends: Ctrl+C cancels ctx but
// does not interrupt a read from the terminal.
func readLine(ctx context.Context, r io.Reader) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		done <- result{strings.TrimRight(line, "\r\n"), err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-done:
		if res.err != nil {
			return "", fmt.Errorf("leer confirmacion: %w", res.err)
		}
		return res.line, nil
	}
}

func pomPrintAuthorization(w io.Writer, g authz.Authorization, now time.Time) {
	state := "vigente"
	if g.ExpiredAt(now) {
		state = "caducada"
	}
	fmt.Fprintf(w, "autorizacion %s (%s)\n  autoriza: %s\n  imagen: %s\n  hallazgos: %s\n  ruta: %s\n  caduca: %s\n",
		printable(g.ID), state, g.AuthorizedBy, g.ImageDigest, strings.Join(g.FindingIDs, ", "), g.Route, g.ExpiresAt.Format(time.RFC3339))
}

func pomStatus(ctx context.Context, a *authz.Authorizer, projectID string, stdout io.Writer) error {
	status, err := a.Status(ctx, projectID)
	if errors.Is(err, store.ErrPomLogBroken) {
		return fmt.Errorf("%s: %w", pomReasons[authz.LogBroken], err)
	}
	if err != nil {
		return err
	}
	enabled := "desactivado"
	if status.Enabled {
		enabled = "activado"
	}
	fmt.Fprintf(stdout, "PoM: %s\n", enabled)
	if status.ClockBehind {
		fmt.Fprintf(stdout, "AVISO: %s; todo queda denegado\n", pomReasons[authz.ClockBehind])
	}
	if len(status.Authorizations) == 0 {
		fmt.Fprintln(stdout, "sin autorizaciones")
	}
	for _, g := range status.Authorizations {
		pomPrintAuthorization(stdout, g, status.Now)
	}
	return nil
}

func pomLog(ctx context.Context, a *authz.Authorizer, projectID string, stdout io.Writer) error {
	log, broken := a.Log(ctx)
	if broken != nil && !errors.Is(broken, store.ErrPomLogBroken) {
		return broken
	}
	for _, e := range log.Entries {
		if projectID != "" && e.ProjectID != projectID {
			continue
		}
		// The data is shown even if the log was altered, so none of it is
		// trusted to be safe for a terminal.
		data := e.Data
		if !json.Valid([]byte(data)) {
			data = fmt.Sprintf("%q", data)
		}
		fmt.Fprintf(stdout, "%d %s %s %s %q %s\n", e.Seq, e.At.Format(time.RFC3339), printable(e.ProjectID), printable(e.Event), e.Actor, printable(data))
	}
	if broken != nil {
		fmt.Fprintln(stdout, "AVISO: la cadena del registro esta ROTA; alguna entrada se altero, borro o recorto. Todo queda denegado.")
		return fmt.Errorf("registro de PoM: %w", broken)
	}
	_, err := fmt.Fprintf(stdout, "cadena correcta: %d entradas en total; ultimo hash: %s\nLa cadena permite detectar cambios, no impedirlos: quien controla el equipo puede rehacerla entera. Guarda el ultimo hash en otro sitio para poder compararlo.\n", log.HeadSeq, log.HeadHash)
	return err
}

// printable replaces what could change the terminal when printed.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// atTerminal reports whether a person can read out and answer in. Both must be
// terminals: with either redirected, nobody saw the text or typed the answer.
func atTerminal(in *os.File, out io.Writer) bool {
	file, ok := out.(*os.File)
	return ok && isTerminal(in) && isTerminal(file)
}
