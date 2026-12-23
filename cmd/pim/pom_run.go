package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/Miguel7293/PiM/internal/datadir"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/pom/client"
	"github.com/Miguel7293/PiM/internal/pom/runner"
	"github.com/Miguel7293/PiM/internal/pom/sandbox"
	"github.com/Miguel7293/PiM/internal/store"
	"github.com/Miguel7293/PiM/internal/version"
)

// pomClientCommand is internal: PiM runs it inside the client container.
const pomClientCommand = sandbox.ClientCommand

func pomClient(ctx context.Context, args []string, stdout io.Writer) error {
	return client.Main(ctx, args, stdout)
}

var pomInconclusive = map[string]string{
	checks.ReasonControlMissing:          "la peticion de control no tuvo una respuesta completa",
	checks.ReasonControlUnexpectedStatus: "la peticion de control respondio con otro codigo HTTP; revisa la ruta",
	checks.ReasonControlUnexpectedMarker: "la respuesta de control no es la esperada; revisa la ruta",
	checks.ReasonCheckMissing:            "la comprobacion no tuvo una respuesta completa",
	checks.ReasonCheckUnexpectedStatus:   "la comprobacion respondio con un codigo HTTP no previsto",
	checks.ReasonCheckRepeatsControl:     "la comprobacion recibio algo ya respondido o guardado del control, como una cache",
	checks.ReasonReachNotProven:          "no se pudo demostrar que se llegara al codigo del paquete",
	runner.ReasonVersionUnreadable:       "no se pudo leer la version instalada; revisa --manifest",
	runner.ReasonVersionMismatch:         "la copia no tiene la version del hallazgo",
	runner.ReasonVersionNotReviewed:      "la comprobacion no se reviso para esa version",
	runner.ReasonCopyNotRunning:          "la copia no arranco o termino antes de responder",
	runner.ReasonCopyOutOfMemory:         "la copia agoto su memoria",
	runner.ReasonCopyNotReady:            "la copia no acepto conexiones a tiempo; revisa el puerto",
	runner.ReasonClientFailed:            "el cliente fallo; revisa la imagen de PiM",
	runner.ReasonClientReportInvalid:     "la respuesta del cliente no es valida; revisa la imagen de PiM",
	runner.ReasonTimeLimit:               "se agoto el tiempo",
}

type pomRunFlags struct {
	image, clientImage, finding, route, manifest string
	port                                         int
}

func (r *pomRunFlags) define(f *flag.FlagSet) {
	f.StringVar(&r.image, "image", "", "ID local de la imagen")
	f.StringVar(&r.clientImage, "client-image", "", "ID local de la imagen de PiM")
	f.StringVar(&r.finding, "finding", "", "ID del hallazgo")
	f.StringVar(&r.route, "route", "", "ruta HTTP")
	f.StringVar(&r.manifest, "manifest", "", "package.json del paquete en la imagen")
	f.IntVar(&r.port, "port", 0, "puerto TCP dentro de la copia")
}

func pomRunner(s *store.SQLiteStore) (*runner.Runner, error) {
	catalog, err := checks.Default()
	if err != nil {
		return nil, err
	}
	dir, err := datadir.Resolve()
	if err != nil {
		return nil, err
	}
	return runner.New(s, catalog, filepath.Join(dir, "pom")), nil
}

func pomRun(ctx context.Context, s *store.SQLiteStore, projectID, by string, f pomRunFlags, stdout io.Writer) error {
	r, err := pomRunner(s)
	if err != nil {
		return err
	}
	out, err := r.Run(ctx, runner.Request{
		ProjectID: projectID, Actor: by, Image: f.image, FindingID: f.finding, Route: f.route, Manifest: f.manifest,
		ClientImage: f.clientImage, Version: version.Version, Port: f.port,
		OnRun: func(id string) {
			fmt.Fprintf(stdout, "ejecucion %s\n  para detenerla: Ctrl+C, o \"pim pom stop %s\" desde otra terminal\n", id, id)
		},
	})
	for _, w := range out.Warnings {
		fmt.Fprintf(stdout, "AVISO: %s\n", printable(w))
	}
	if out.Validation != nil {
		pomPrintValidation(stdout, *out.Validation)
	}
	if out.Kept != nil {
		pomPrintKept(stdout, *out.Kept)
	}
	return pomRunError(err)
}

func pomPrintValidation(w io.Writer, v findings.Validation) {
	switch v.Result {
	case findings.Confirmed:
		fmt.Fprintln(w, "CONFIRMADO: el efecto esperado se vio en la copia.")
	case findings.Refuted:
		fmt.Fprintln(w, `NO REPRODUCIDO: el efecto no ocurrio en esta copia y por esta ruta. No significa "seguro".`)
	default:
		text := pomInconclusive[v.Reason]
		if text == "" {
			text = "no se pudo comprobar"
		}
		fmt.Fprintf(w, "NO CONCLUYENTE: %s (%s). No dice nada sobre el hallazgo.\n", text, v.Reason)
	}
	if v.Detail != "" {
		fmt.Fprintf(w, "  %s\n", printable(v.Detail))
	}
}

// pomPrintKept says that the attempt just shown did not replace a confirmed result.
func pomPrintKept(w io.Writer, v findings.Validation) {
	date := ""
	if v.At != nil {
		date = " del " + v.At.Format(time.RFC3339)
	}
	fmt.Fprintf(w, "AVISO: se conserva el resultado anterior con esta misma imagen: CONFIRMADO%s. Este intento queda solo en el registro.\n", date)
}

// pomRunError explains every error that Run and Stop join, one per line.
func pomRunError(err error) error {
	var port *runner.PortError
	var image *runner.ImageError
	var cleanup *runner.CleanupError
	switch e := err.(type) {
	case nil:
		return nil
	case *authz.DeniedError:
		return pomError(e)
	case interface{ Unwrap() []error }:
		var all []error
		for _, part := range e.Unwrap() {
			all = append(all, pomRunError(part))
		}
		return errors.Join(all...)
	}
	switch {
	case errors.Is(err, runner.ErrNoCheck):
		return errors.New("no hay ninguna comprobacion disponible para este hallazgo; no se ha ejecutado nada")
	case errors.Is(err, runner.ErrManifest):
		return errors.New("--manifest debe ser la ruta absoluta, dentro de la imagen, de node_modules/PAQUETE/package.json del paquete del hallazgo")
	case errors.Is(err, runner.ErrUnknownRun):
		return errors.New("esa ejecucion no existe o ya termino")
	case errors.Is(err, runner.ErrStopped):
		return errors.New("ejecucion detenida; no hay resultado")
	case errors.As(err, &port):
		return fmt.Errorf("indica con --port el puerto TCP de la aplicacion dentro de la copia; la imagen declara: %v", port.Declared)
	case errors.As(err, &image) && image.Client:
		return fmt.Errorf("imagen de PiM para el cliente: %w; descarga la oficial de esta version o indica otra con --client-image sha256:ID", image.Err)
	case errors.As(err, &image):
		return fmt.Errorf("imagen de la aplicacion: %w; debe estar en este equipo, y su ID se ve con: docker image inspect --format \"{{.Id}}\" NOMBRE", image.Err)
	case errors.As(err, &cleanup):
		return fmt.Errorf("puede quedar algo de la ejecucion %s: %w; repite \"pim pom stop %s\", o busca sus contenedores con: docker ps --all --filter label=pim.pom.run=%s", printable(cleanup.Run), cleanup.Err, printable(cleanup.Run), printable(cleanup.Run))
	}
	return err
}

func pomStop(ctx context.Context, s *store.SQLiteStore, by, id string, stdout io.Writer) error {
	r, err := pomRunner(s)
	if err != nil {
		return err
	}
	stopped, err := r.Stop(ctx, by, id)
	for _, id := range stopped {
		fmt.Fprintf(stdout, "ejecucion %s detenida; no queda ningun contenedor suyo\n", printable(id))
	}
	if len(stopped) == 0 && err == nil {
		fmt.Fprintln(stdout, "no hay ninguna ejecucion")
	}
	return pomRunError(err)
}
