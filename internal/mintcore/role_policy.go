package mintcore

// Experiment 0033 (fullsend-ai/experiments): per-role, per-level workflow
// policy for the mint. Not proposed for merge as is; it measures what the
// mint needs so that ADR 0101's installer/write level is issued only to
// the upstream apply workflow on a default-branch push.
//
// ROLE_LEVEL_POLICY is a JSON map role → level → policy. A role and level
// with no entry keep today's behavior (global ALLOWED_WORKFLOW_FILES only).
//
//	{"installer": {"write": {
//	  "workflow_files": ["fullsend-ai/fullsend/.github/workflows/reusable-repos-apply.yml"],
//	  "events": ["push"],          // fix A
//	  "default_branch": true,      // fix A (one GitHub API lookup)
//	  "environment": "fullsend-installer" // fix B
//	}}}

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// RoleLevelPolicy constrains which workflow runs may request one role and level.
type RoleLevelPolicy struct {
	// WorkflowFiles lists full workflow paths without a ref, for example
	// "fullsend-ai/fullsend/.github/workflows/reusable-repos-apply.yml".
	// The job_workflow_ref claim, without its "@ref", must equal one entry.
	// Required: binding the role and level to workflows is the point.
	WorkflowFiles []string `json:"workflow_files"`
	// Events, when set, lists the accepted event_name claim values.
	Events []string `json:"events,omitempty"`
	// DefaultBranch, when true, requires the ref claim to be the calling
	// repository's default branch. The mint reads the default branch from
	// the GitHub API, because the OIDC token does not carry it.
	DefaultBranch bool `json:"default_branch,omitempty"`
	// Environment, when set, requires the environment claim to equal it.
	// The repository's deployment environment, not the mint, then limits
	// which branches can run the job.
	Environment string `json:"environment,omitempty"`
}

// ParseRoleLevelPolicy parses and validates ROLE_LEVEL_POLICY. Call it after
// custom roles are registered so that HasRole and level lookups see them.
func ParseRoleLevelPolicy(raw string) (map[string]map[string]RoleLevelPolicy, error) {
	var policies map[string]map[string]RoleLevelPolicy
	if err := json.Unmarshal([]byte(raw), &policies); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	for role, levels := range policies {
		if !RolePattern.MatchString(role) || !HasRole(role) {
			return nil, fmt.Errorf("unknown role %q", role)
		}
		for level, p := range levels {
			if _, err := RolePermissionsForLevel(role, level); err != nil {
				return nil, fmt.Errorf("role %q: %w", role, err)
			}
			if len(p.WorkflowFiles) == 0 {
				return nil, fmt.Errorf("role %q level %q: workflow_files must not be empty", role, level)
			}
			for i, wf := range p.WorkflowFiles {
				wf = strings.ToLower(strings.TrimSpace(wf))
				if strings.Contains(wf, "@") || !strings.Contains(wf, "/.github/workflows/") {
					return nil, fmt.Errorf("role %q level %q: workflow_files entry %q must be owner/repo/.github/workflows/<file> without a ref", role, level, wf)
				}
				p.WorkflowFiles[i] = wf
			}
			levels[level] = p
		}
	}
	return policies, nil
}

var errRolePolicyDenied = errors.New("workflow run not allowed for this role and level")

// checkClaimsPolicy applies the claim-only parts of a policy (no I/O).
func checkClaimsPolicy(p RoleLevelPolicy, claims *Claims) error {
	ref := strings.ToLower(claims.JobWorkflowRef)
	if at := strings.Index(ref, "@"); at > 0 {
		ref = ref[:at]
	}
	matched := false
	for _, wf := range p.WorkflowFiles {
		if ref == wf {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("%w: workflow %q not bound", errRolePolicyDenied, claims.JobWorkflowRef)
	}
	if len(p.Events) > 0 {
		ok := false
		for _, e := range p.Events {
			if claims.EventName == e {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%w: event %q", errRolePolicyDenied, claims.EventName)
		}
	}
	if p.Environment != "" && claims.Environment != p.Environment {
		return fmt.Errorf("%w: environment %q", errRolePolicyDenied, claims.Environment)
	}
	return nil
}

// checkDefaultBranch reports whether claims.Ref is the caller repository's
// default branch. It costs a JWT, an installation lookup, a metadata:read
// token, and a repository read, all with the role's own App.
func (h *Handler) checkDefaultBranch(ctx context.Context, role string, claims *Claims) error {
	owner, repo, ok := strings.Cut(claims.Repository, "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("%w: malformed repository claim", errRolePolicyDenied)
	}
	if !strings.HasPrefix(claims.Ref, "refs/heads/") {
		return fmt.Errorf("%w: ref %q is not a branch", errRolePolicyDenied, claims.Ref)
	}
	appID, err := h.lookupRoleAppID(role)
	if err != nil {
		return err
	}
	pemData, err := h.pemAccessor.AccessPEM(ctx, role)
	if err != nil {
		return err
	}
	jwt, err := GenerateAppJWT(appID, pemData)
	zeroSlice(pemData)
	if err != nil {
		return err
	}
	installationID, err := FindInstallation(ctx, h.githubBaseURL, jwt, owner, repo)
	if err != nil {
		return err
	}
	token, err := createInstallationTokenWithPermissions(ctx, h.githubBaseURL, jwt, installationID, map[string]string{"metadata": "read"}, []string{repo})
	if err != nil {
		return err
	}
	branch, err := getDefaultBranch(ctx, h.githubBaseURL, token, owner, repo)
	if err != nil {
		return err
	}
	if claims.Ref != "refs/heads/"+branch {
		return fmt.Errorf("%w: ref %q is not the default branch %q", errRolePolicyDenied, claims.Ref, branch)
	}
	return nil
}

func getDefaultBranch(ctx context.Context, githubBaseURL, token, owner, repo string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s", githubBaseURL, owner, repo), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", githubUserAgent())
	resp, err := mintHTTP(req)
	if err != nil {
		return "", fmt.Errorf("reading repository: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("reading repository %s/%s returned status %d", owner, repo, resp.StatusCode)
	}
	var body struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("decoding repository: %w", err)
	}
	if body.DefaultBranch == "" {
		return "", fmt.Errorf("repository %s/%s has no default branch", owner, repo)
	}
	return body.DefaultBranch, nil
}

// enforceRoleLevelPolicy applies the policy for role and level, if any.
func (h *Handler) enforceRoleLevelPolicy(ctx context.Context, role, level string, claims *Claims) error {
	p, ok := h.roleLevelPolicy[role][level]
	if !ok {
		return nil
	}
	if err := checkClaimsPolicy(p, claims); err != nil {
		return err
	}
	if p.DefaultBranch {
		if err := h.checkDefaultBranch(ctx, role, claims); err != nil {
			if errors.Is(err, errRolePolicyDenied) {
				return err
			}
			return fmt.Errorf("%w: default branch lookup failed: %v", errRolePolicyDenied, err)
		}
	}
	return nil
}
