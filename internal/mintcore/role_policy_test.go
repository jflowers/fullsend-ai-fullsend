package mintcore

// Experiment 0033, hypotheses H1a–H1c. See role_policy.go.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	applyWorkflow    = "fullsend-ai/fullsend/.github/workflows/reusable-repos-apply.yml"
	dispatchWorkflow = "fullsend-ai/fullsend/.github/workflows/reusable-dispatch.yml"
	installerRoles   = `{"installer":{"levels":{
		"read":{"actions_variables":"read","secrets":"read","contents":"read","pull_requests":"read","workflows":"read","metadata":"read"},
		"write":{"actions_variables":"write","secrets":"write","contents":"write","pull_requests":"write","workflows":"write","metadata":"read"}}}}`
	policyFixA = `{"installer":{"write":{"workflow_files":["` + applyWorkflow + `"],"events":["push"],"default_branch":true}}}`
	policyFixB = `{"installer":{"write":{"workflow_files":["` + applyWorkflow + `"],"environment":"fullsend-installer"}}}`
)

type installerEnv struct {
	env        *testOIDCEnv
	repoReads  atomic.Int32
	tokenCalls atomic.Int32
}

// newInstallerEnv builds a mint with the installer custom role, the hosted
// default ALLOWED_WORKFLOW_FILES=* and an optional ROLE_LEVEL_POLICY. The fake
// GitHub API reports "main" as the default branch of test-org/test-repo.
func newInstallerEnv(t *testing.T, policy string) *installerEnv {
	t.Helper()
	t.Setenv("CUSTOM_ROLE_PERMISSIONS", installerRoles)
	t.Cleanup(func() { _ = RegisterCustomRoleLevels(nil) })
	t.Setenv("ROLE_APP_IDS", `{"installer":"300"}`)
	t.Setenv("PER_REPO_WIF_REPOS", "*")
	t.Setenv("ALLOWED_WORKFLOW_FILES", "*")
	if policy != "" {
		t.Setenv("ROLE_LEVEL_POLICY", policy)
	}
	pemData, err := generateTestRSAKey()
	if err != nil {
		t.Fatalf("generating test key: %v", err)
	}
	ie := &installerEnv{}
	ie.env = newTestOIDCEnv(t, &fakePEMAccessor{pems: map[string][]byte{"installer": pemData}})
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/installation"):
			json.NewEncoder(w).Encode(installationResponse{ID: 1, Account: struct {
				Login string `json:"login"`
			}{Login: "test-org"}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			ie.tokenCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(installationTokenResponse{Token: "ghs_test", ExpiresAt: "2026-12-03T12:00:00Z"})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/actions/variables/FULLSEND_FOREIGN_"):
			// No repo-level FOREIGN grant (ADR 0083) on the other repository.
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/test-org/test-repo":
			ie.repoReads.Add(1)
			json.NewEncoder(w).Encode(map[string]string{"default_branch": "main"})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(github.Close)
	ie.env.handler.githubBaseURL = github.URL
	return ie
}

func (ie *installerEnv) request(t *testing.T, level string, claims map[string]interface{}, repos string) *httptest.ResponseRecorder {
	t.Helper()
	token := ie.env.signToken(t, claims)
	body := `{"role":"installer","level":"` + level + `","repos":` + repos + `}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/token", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	ie.env.handler.ServeHTTP(rec, req)
	return rec
}

func run(workflow, event, ref string) map[string]interface{} {
	return map[string]interface{}{
		"job_workflow_ref": workflow + "@refs/tags/v0.60.0",
		"event_name":       event,
		"ref":              ref,
	}
}

// H1a/H1b on today's mint: any allowed upstream workflow, on any event and
// branch, receives installer/write. This is the gap ADR 0101 must close.
func TestInstallerGap_TodayAnyWorkflowAnyEvent(t *testing.T) {
	ie := newInstallerEnv(t, "")
	for name, claims := range map[string]map[string]interface{}{
		"dispatch on pull_request":   run(dispatchWorkflow, "pull_request", "refs/pull/7/merge"),
		"apply on feature branch":    run(applyWorkflow, "push", "refs/heads/feature"),
		"apply on workflow_dispatch": run(applyWorkflow, "workflow_dispatch", "refs/heads/main"),
	} {
		if rec := ie.request(t, "write", claims, `["test-repo"]`); rec.Code != http.StatusOK {
			t.Errorf("%s: expected today's mint to issue (200), got %d: %s", name, rec.Code, rec.Body.String())
		}
	}
}

// H1c on today's mint: a per-repo caller cannot request another repository.
func TestInstallerScope_OtherRepoDenied(t *testing.T) {
	ie := newInstallerEnv(t, policyFixA)
	rec := ie.request(t, "write", run(applyWorkflow, "push", "refs/heads/main"), `["other-repo"]`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestInstallerFixA(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]interface{}
		level  string
		want   int
	}{
		{"H1a dispatch workflow", run(dispatchWorkflow, "push", "refs/heads/main"), "write", http.StatusForbidden},
		{"H1a apply workflow from another host", run("evil/fork/.github/workflows/reusable-repos-apply.yml", "push", "refs/heads/main"), "write", http.StatusUnauthorized},
		{"H1b pull_request", run(applyWorkflow, "pull_request", "refs/pull/7/merge"), "write", http.StatusForbidden},
		{"H1b workflow_dispatch", run(applyWorkflow, "workflow_dispatch", "refs/heads/main"), "write", http.StatusForbidden},
		{"H1b push to other branch", run(applyWorkflow, "push", "refs/heads/feature"), "write", http.StatusForbidden},
		{"H1b push tag", run(applyWorkflow, "push", "refs/tags/v1"), "write", http.StatusForbidden},
		{"allowed: push to default branch", run(applyWorkflow, "push", "refs/heads/main"), "write", http.StatusOK},
		{"read level not bound", run(dispatchWorkflow, "pull_request", "refs/pull/7/merge"), "read", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ie := newInstallerEnv(t, policyFixA)
			rec := ie.request(t, tc.level, tc.claims, `["test-repo"]`)
			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}

// Cost of fix A: one extra repository read and one extra token per write mint.
func TestInstallerFixA_LookupCost(t *testing.T) {
	ie := newInstallerEnv(t, policyFixA)
	if rec := ie.request(t, "write", run(applyWorkflow, "push", "refs/heads/main"), `["test-repo"]`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := ie.repoReads.Load(); got != 1 {
		t.Errorf("expected 1 repository read, got %d", got)
	}
	if got := ie.tokenCalls.Load(); got != 2 {
		t.Errorf("expected 2 token requests (metadata lookup + installer), got %d", got)
	}
}

func TestInstallerFixB(t *testing.T) {
	withEnv := func(c map[string]interface{}, env interface{}) map[string]interface{} {
		c["environment"] = env
		return c
	}
	cases := []struct {
		name   string
		claims map[string]interface{}
		want   int
	}{
		{"no environment claim", run(applyWorkflow, "push", "refs/heads/main"), http.StatusForbidden},
		{"other environment", withEnv(run(applyWorkflow, "push", "refs/heads/main"), "staging"), http.StatusForbidden},
		{"dispatch workflow with environment", withEnv(run(dispatchWorkflow, "push", "refs/heads/main"), "fullsend-installer"), http.StatusForbidden},
		{"allowed: environment on default branch", withEnv(run(applyWorkflow, "push", "refs/heads/main"), "fullsend-installer"), http.StatusOK},
		// The mint cannot see the branch policy: it trusts the environment.
		// If the environment has no branch policy, or GitHub created it on
		// first use, any branch and event pass. See the experiment results.
		{"environment on feature branch (mint cannot tell)", withEnv(run(applyWorkflow, "pull_request", "refs/heads/feature"), "fullsend-installer"), http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ie := newInstallerEnv(t, policyFixB)
			rec := ie.request(t, "write", tc.claims, `["test-repo"]`)
			if rec.Code != tc.want {
				t.Fatalf("expected %d, got %d: %s", tc.want, rec.Code, rec.Body.String())
			}
			if ie.repoReads.Load() != 0 {
				t.Errorf("fix B must not read the repository")
			}
		})
	}
}

func TestParseRoleLevelPolicy_Rejects(t *testing.T) {
	t.Setenv("CUSTOM_ROLE_PERMISSIONS", "")
	levels, err := ParseCustomRolePermissions(installerRoles)
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterCustomRoleLevels(levels); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = RegisterCustomRoleLevels(nil) })
	for name, raw := range map[string]string{
		"bad json":        `{`,
		"unknown role":    `{"nope":{"write":{"workflow_files":["` + applyWorkflow + `"]}}}`,
		"unknown level":   `{"installer":{"admin":{"workflow_files":["` + applyWorkflow + `"]}}}`,
		"no workflows":    `{"installer":{"write":{"events":["push"]}}}`,
		"ref in workflow": `{"installer":{"write":{"workflow_files":["` + applyWorkflow + `@main"]}}}`,
		"basename only":   `{"installer":{"write":{"workflow_files":["reusable-repos-apply.yml"]}}}`,
	} {
		if _, err := ParseRoleLevelPolicy(raw); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
