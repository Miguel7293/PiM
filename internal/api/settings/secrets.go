package settings

import (
	"net/http"
	"regexp"

	"github.com/Miguel7293/PiM/internal/secrets"
)

// secretName matches the names secrets.Store accepts; checking it here also
// covers Delete, which does not validate.
var secretName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func (s *Service) listSecrets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string][]string{"names": s.secrets.Names()})
}

func (s *Service) putSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !secretName.MatchString(name) {
		writeError(w, http.StatusBadRequest, secrets.ErrInvalidName.Error())
		return
	}
	var body struct {
		Value *string `json:"value"`
	}
	if err := decodeBody(r, &body); err != nil {
		bodyError(w, err)
		return
	}
	if body.Value == nil {
		writeError(w, http.StatusBadRequest, `"value" is required`)
		return
	}
	if err := s.secrets.Set(name, *body.Value); err != nil {
		switch err {
		case secrets.ErrInvalidName, secrets.ErrInvalidValue:
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "cannot save the secret")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "configured": true})
}

func (s *Service) deleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !secretName.MatchString(name) {
		writeError(w, http.StatusBadRequest, secrets.ErrInvalidName.Error())
		return
	}
	if err := s.secrets.Delete(name); err != nil {
		writeError(w, http.StatusInternalServerError, "cannot delete the secret")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
