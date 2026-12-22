package authz

import (
	"crypto/sha256"
	"encoding/hex"
)

// PENDING LEGAL REVIEW: nobody with legal expertise has reviewed these texts
// yet. Do not publish a release with PoM until that happens. Keep both
// languages equivalent, and never claim that following them gives legal cover.
var legalTexts = map[string]string{
	"es": `COMPROBACIÓN EN UNA COPIA DE LA APLICACION (PoM)
[Borrador pendiente de revisión legal]

Al activar PoM en este proyecto declaras que:

1. La aplicación es tuya, o tienes permiso escrito de su titular para hacer
   estas pruebas. No lo uses con aplicaciones de terceros sin ese permiso.
2. Usarás una imagen sin datos reales: ni datos personales, ni credenciales,
   ni copias de producción.
3. Entiendes que un contenedor no es una barrera total: comparte el núcleo del
   sistema. PoM no sirve para abrir código sospechoso.
4. Conoces las leyes que se te aplican. En Perú, la Ley 30096, Ley de Delitos
   Informáticos, sanciona entre otras conductas el acceso ilícito a sistemas
   informáticos.

Este texto es informativo. No es asesoría legal, y cumplirlo no garantiza que
una prueba sea legal.
`,
	"en": `CHECKING A COPY OF THE APPLICATION (PoM)
[Draft pending legal review]

By enabling PoM for this project you declare that:

1. The application is yours, or you have written permission from its owner to
   run these tests. Do not use it on third-party applications without it.
2. You will use an image without real data: no personal data, no credentials
   and no copies of production.
3. You understand that a container is not a complete barrier: it shares the
   system kernel. PoM is not meant for opening suspicious code.
4. You know the laws that apply to you. In Peru, Law 30096 on computer crimes
   punishes, among other conduct, unlawful access to computer systems.

This text is informative. It is not legal advice, and following it does not
guarantee that a test is legal.
`,
}

// LegalText returns the text to accept before enabling PoM, in "es" or "en".
func LegalText(lang string) (string, bool) {
	text, ok := legalTexts[lang]
	return text, ok
}

func textHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
