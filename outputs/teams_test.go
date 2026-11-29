package outputs

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTeamsOutput_SendEscapesTitle(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	teams := &TeamsOutput{Name: "my-teams", Webhook: srv.URL}
	require.NoError(t, teams.Init())

	_, err := teams.Send(map[string]string{"title": `Scope "R&D" <b>x</b> \ end`, "description": "<p>body</p>"})
	require.NoError(t, err)

	// TitleH2 ends with a raw newline inside the JSON string (existing behavior, accepted by Teams).
	var payload struct {
		Text string `json:"text"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.ReplaceAll(string(body), "\n", `\n`)), &payload), string(body))
	assert.Equal(t, "<h2>Scope &#34;R&amp;D&#34; &lt;b&gt;x&lt;/b&gt; \\ end</h2>\n<p>body</p>", payload.Text)
}

func TestTeamsOutput_SendPlainTitleUnchanged(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	teams := &TeamsOutput{Name: "my-teams", Webhook: srv.URL}
	require.NoError(t, teams.Init())

	_, err := teams.Send(map[string]string{"title": "Aqua security | Image | nginx:1.25 | Scan report", "description": "body"})
	require.NoError(t, err)
	assert.Equal(t, "{\"text\":\"<h2>Aqua security | Image | nginx:1.25 | Scan report</h2>\nbody\"}", string(body))
}

// The HTML templates write " and ' as &#34; and &#39; (html_escape in rego-templates/common/common.rego).
func TestCleanupForAdaptiveCardDecodesEscapedQuotes(t *testing.T) {
	assert.Equal(t, `Policy: can't run "sh"`, cleanupForAdaptiveCard("<p>Policy: can&#39;t run &#34;sh&#34;</p>"))

	// adaptive-card and raw-message-json build the body with encoding/json, which writes & as &,
	// so a JSON body has no entity to decode and stays as it is
	body, err := json.Marshal(map[string]string{"image": `it&#39;s &#34;sh&#34;`})
	require.NoError(t, err)
	assert.Equal(t, string(body), cleanupForAdaptiveCard(string(body)))
}
