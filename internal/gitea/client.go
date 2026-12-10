package gitea

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxResponseSize limits Gitea API response bodies to 10 MB.
const maxResponseSize = 10 << 20

var safeBareRefName = regexp.MustCompile(`^refs/[A-Za-z0-9._/\-]+$`)

type Client struct {
	baseURL string
	http    *http.Client

	credentialMu    sync.RWMutex
	pullRepair      sync.Map // fallback for consumers without a durable state store
	pullRepairState NativePullRepairState
	token           string

	// adminUser is the login owning the admin token. Gitea gates the
	// user-token lifecycle endpoints behind Basic (or reverse-proxy) auth, so
	// PAT administration sends Basic adminUser:token instead of the token
	// header. Empty adminUser disables those methods.
	adminUser string
}

type User struct {
	ID       int64  `json:"id"`
	Login    string `json:"login"`
	FullName string `json:"full_name,omitempty"`
	Email    string `json:"email"`
	IsAdmin  bool   `json:"is_admin"`
}

type Organization struct {
	ID          int64  `json:"id"`
	UserName    string `json:"username"`
	Visibility  string `json:"visibility"`
	Description string `json:"description"`
}

type Team struct {
	ID                      int64             `json:"id"`
	Name                    string            `json:"name"`
	Description             string            `json:"description"`
	Organization            *Organization     `json:"organization,omitempty"`
	IncludesAllRepositories bool              `json:"includes_all_repositories"`
	CanCreateOrgRepo        bool              `json:"can_create_org_repo"`
	Permission              string            `json:"permission"`
	UnitsMap                map[string]string `json:"units_map,omitempty"`
}

type TeamSpec struct {
	Name                    string
	Description             string
	IncludesAllRepositories bool
	CanCreateOrgRepo        bool
	Permission              string
	UnitsMap                map[string]string
}

type Repository struct {
	ID       int64  `json:"id"`
	Owner    string `json:"owner"`
	Name     string `json:"name"`
	CloneURL string `json:"clone_url"`
	SSHURL   string `json:"ssh_url"`
	HTMLURL  string `json:"html_url"`
	Private  bool   `json:"private"`
	// Internal marks a non-private repository owned by a private
	// organization. Gitea computes it as !IsPrivate && owner is private, so
	// Private alone does not imply the repository is publicly readable.
	Internal bool `json:"internal"`
	Archived bool `json:"archived"`
	Empty    bool `json:"empty"`
	Mirror   bool `json:"mirror"`
}

// PubliclyReadable reports whether unauthenticated users may read the
// repository. Anonymous GRASP access requires this to be true.
func (r Repository) PubliclyReadable() bool {
	return !r.Private && !r.Internal
}

// AccessToken is a Gitea personal access token. Token carries the plaintext
// and is only non-empty in the creation response; it must never be persisted
// unencrypted or logged.
type AccessToken struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Token          string   `json:"sha1"`
	TokenLastEight string   `json:"token_last_eight"`
	Scopes         []string `json:"scopes"`
}

type Issue struct {
	ID     int64  `json:"id"`
	Index  int64  `json:"index"`
	Number int64  `json:"number,omitempty"`
	Title  string `json:"title"`
	Body   string `json:"body,omitempty"`
	State  string `json:"state"`
}

type PullRequest struct {
	ID      int64  `json:"id"`
	Index   int64  `json:"index"`
	Number  int64  `json:"number,omitempty"`
	Title   string `json:"title"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

type IssueComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

// Label is a repository label returned by the Gitea issue-label API.
type Label struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func NewClient(baseURL string, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

// WithAdminUser enables PAT administration by naming the login that owns the
// admin token. It returns the receiver for chained construction.
func (c *Client) WithAdminUser(login string) *Client {
	c.adminUser = strings.TrimSpace(login)
	return c
}

// SetAdminToken atomically replaces the credential used by subsequent Gitea
// requests. Callers must validate the candidate before invoking this method.
func (c *Client) SetAdminToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "\x00\r\n") {
		return fmt.Errorf("gitea admin token is invalid")
	}
	c.credentialMu.Lock()
	c.token = token
	c.credentialMu.Unlock()
	return nil
}

func (c *Client) adminToken() string {
	c.credentialMu.RLock()
	defer c.credentialMu.RUnlock()
	return c.token
}

// ValidateAdminToken proves that a candidate token authenticates as the
// configured administrator without changing the live credential.
func (c *Client) ValidateAdminToken(ctx context.Context, token, expectedLogin string) error {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "\x00\r\n") {
		return fmt.Errorf("gitea admin token is invalid")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/user", nil)
	if err != nil {
		return fmt.Errorf("build Gitea credential validation request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "token "+token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("validate Gitea admin credential: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseSize))
		return fmt.Errorf("validate Gitea admin credential: status %d", resp.StatusCode)
	}
	var user User
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&user); err != nil {
		return fmt.Errorf("decode Gitea credential identity: %w", err)
	}
	if expectedLogin = strings.TrimSpace(expectedLogin); expectedLogin != "" && user.Login != expectedLogin {
		return fmt.Errorf("Gitea credential identity mismatch: got %q, want %q", user.Login, expectedLogin)
	}
	if !user.IsAdmin {
		return fmt.Errorf("Gitea credential identity %q is not an administrator", user.Login)
	}
	return nil
}

// PATAdministrationEnabled reports whether admin Basic-auth PAT lifecycle
// calls are configured.
func (c *Client) PATAdministrationEnabled() bool {
	return c.adminUser != ""
}

// CreateUserAccessToken mints a personal access token for another user via
// the admin account. Gitea returns the token plaintext exactly once. The
// endpoint requires Basic authentication (reqBasicOrRevProxyAuth), performed
// as adminUser:adminToken.
func (c *Client) CreateUserAccessToken(ctx context.Context, username, tokenName string, scopes []string) (AccessToken, error) {
	if c.adminUser == "" {
		return AccessToken{}, fmt.Errorf("gitea admin user is not configured for PAT administration")
	}
	if len(scopes) == 0 {
		return AccessToken{}, fmt.Errorf("gitea access tokens require at least one scope")
	}
	body := map[string]any{
		"name":   tokenName,
		"scopes": scopes,
	}
	resp, err := c.doJSONBasic(ctx, http.MethodPost, "/api/v1/users/"+url.PathEscape(username)+"/tokens", body)
	if err != nil {
		return AccessToken{}, fmt.Errorf("create access token for %q: %w", username, err)
	}
	var token AccessToken
	if err := json.Unmarshal(resp, &token); err != nil {
		return AccessToken{}, fmt.Errorf("decode gitea access token: %w", err)
	}
	if token.Token == "" {
		return AccessToken{}, fmt.Errorf("gitea returned no token plaintext for %q", username)
	}
	// Without a usable id, deletion would target /tokens/0; without the exact
	// requested name, the record could not be reconciled by name either.
	if token.ID <= 0 {
		return AccessToken{}, fmt.Errorf("gitea returned no usable token id for %q", username)
	}
	if token.Name != tokenName {
		return AccessToken{}, fmt.Errorf("gitea returned token name %q, want %q", token.Name, tokenName)
	}
	return token, nil
}

// DeleteUserAccessToken deletes a user's token by numeric id or, when the id
// is unavailable, by unique name. A 404 surfaces as an HTTPError so callers
// can treat missing tokens as already-cleaned via IsNotFound.
func (c *Client) DeleteUserAccessToken(ctx context.Context, username, tokenRef string) error {
	if c.adminUser == "" {
		return fmt.Errorf("gitea admin user is not configured for PAT administration")
	}
	if strings.TrimSpace(tokenRef) == "" {
		return fmt.Errorf("token reference is required")
	}
	if _, err := c.doJSONBasic(ctx, http.MethodDelete, "/api/v1/users/"+url.PathEscape(username)+"/tokens/"+url.PathEscape(tokenRef), nil); err != nil {
		return fmt.Errorf("delete access token for %q: %w", username, err)
	}
	return nil
}

// CreateOrg creates a new organization and fails if the name is already in
// use. Use this for an unlinked external identity so an existing tenant cannot
// be silently adopted.
func (c *Client) CreateOrg(ctx context.Context, org string) error {
	payload := map[string]string{
		"username":   org,
		"visibility": "public",
	}
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/v1/orgs", payload); err != nil {
		return fmt.Errorf("create unlinked org %q: %w", org, err)
	}
	return nil
}

// EnsureOrg is idempotent and may accept an existing organization. Callers must
// use it only after a durable ownership link has been established.
func (c *Client) EnsureOrg(ctx context.Context, org string) error {
	_, err := c.getOrg(ctx, org)
	if err == nil {
		return nil
	}

	if !isNotFound(err) {
		return err
	}

	payload := map[string]string{
		"username":   org,
		"visibility": "public",
	}
	_, err = c.doJSON(ctx, http.MethodPost, "/api/v1/orgs", payload)
	if err == nil {
		return nil
	}
	if isConflict(err) {
		return nil
	}
	return err
}

// CreateManagedOrganization strictly creates a private tenant organization.
// It never recovers a conflict by adopting the existing name.
func (c *Client) CreateManagedOrganization(ctx context.Context, name, marker string) (Organization, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/orgs", map[string]string{"username": name, "visibility": "private", "description": marker})
	if err != nil {
		return Organization{}, fmt.Errorf("create managed organization %q: %w", name, err)
	}
	var org Organization
	if err := json.Unmarshal(resp, &org); err != nil {
		return org, fmt.Errorf("decode managed organization: %w", err)
	}
	if org.ID <= 0 || org.UserName != name || org.Visibility != "private" || org.Description != marker {
		return Organization{}, fmt.Errorf("managed organization response did not match requested identity and marker")
	}
	return org, nil
}

func (c *Client) GetOrganization(ctx context.Context, name string) (Organization, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(name), nil)
	if err != nil {
		return Organization{}, err
	}
	var org Organization
	if err := json.Unmarshal(resp, &org); err != nil {
		return org, err
	}
	return org, nil
}

func (c *Client) CreateTeam(ctx context.Context, org string, spec TeamSpec) (Team, error) {
	units := make([]string, 0, len(spec.UnitsMap))
	for unit := range spec.UnitsMap {
		units = append(units, unit)
	}
	body := map[string]any{"name": spec.Name, "description": spec.Description, "includes_all_repositories": spec.IncludesAllRepositories, "can_create_org_repo": spec.CanCreateOrgRepo, "permission": spec.Permission, "units": units, "units_map": spec.UnitsMap}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(org)+"/teams", body)
	if err != nil {
		return Team{}, err
	}
	var team Team
	if err := json.Unmarshal(resp, &team); err != nil {
		return team, err
	}
	validUnits := len(team.UnitsMap) == len(spec.UnitsMap)
	for k, v := range spec.UnitsMap {
		if team.UnitsMap[k] != v {
			validUnits = false
		}
	}
	if team.ID <= 0 || team.Name != spec.Name || team.Description != spec.Description || team.Organization == nil || team.Organization.UserName != org || team.Permission != spec.Permission || team.IncludesAllRepositories != spec.IncludesAllRepositories || team.CanCreateOrgRepo != spec.CanCreateOrgRepo || !validUnits {
		return Team{}, fmt.Errorf("team response did not match requested identity and policy")
	}
	return team, nil
}
func (c *Client) ListTeams(ctx context.Context, org string) ([]Team, error) {
	var out []Team
	for page := 1; ; page++ {
		resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(org)+"/teams?limit=50&page="+fmt.Sprint(page), nil)
		if err != nil {
			return nil, err
		}
		var batch []Team
		if err := json.Unmarshal(resp, &batch); err != nil {
			return nil, err
		}
		out = append(out, batch...)
		if len(batch) < 50 {
			return out, nil
		}
	}
}
func (c *Client) GetTeam(ctx context.Context, id int64) (Team, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/teams/"+fmt.Sprint(id), nil)
	if err != nil {
		return Team{}, err
	}
	var out Team
	err = json.Unmarshal(resp, &out)
	return out, err
}
func (c *Client) ListTeamMembers(ctx context.Context, id int64) ([]User, error) {
	var out []User
	for page := 1; ; page++ {
		resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/teams/"+fmt.Sprint(id)+"/members?limit=50&page="+fmt.Sprint(page), nil)
		if err != nil {
			return nil, err
		}
		var batch []User
		if err := json.Unmarshal(resp, &batch); err != nil {
			return nil, err
		}
		out = append(out, batch...)
		if len(batch) < 50 {
			return out, nil
		}
	}
}
func (c *Client) AddTeamMember(ctx context.Context, id int64, user string) error {
	_, err := c.doJSON(ctx, http.MethodPut, "/api/v1/teams/"+fmt.Sprint(id)+"/members/"+url.PathEscape(user), nil)
	return err
}
func (c *Client) RemoveTeamMember(ctx context.Context, id int64, user string) error {
	_, err := c.doJSON(ctx, http.MethodDelete, "/api/v1/teams/"+fmt.Sprint(id)+"/members/"+url.PathEscape(user), nil)
	if isNotFound(err) {
		return nil
	}
	return err
}
func (c *Client) IsOrganizationMember(ctx context.Context, org, user string) (bool, error) {
	_, err := c.doJSON(ctx, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(org)+"/members/"+url.PathEscape(user), nil)
	if isNotFound(err) {
		return false, nil
	}
	return err == nil, err
}
func (c *Client) RemoveOrganizationMember(ctx context.Context, org, user string) error {
	_, err := c.doJSON(ctx, http.MethodDelete, "/api/v1/orgs/"+url.PathEscape(org)+"/members/"+url.PathEscape(user), nil)
	if isNotFound(err) {
		return nil
	}
	return err
}
func (c *Client) AddOrUpdateCollaborator(ctx context.Context, owner, repo, user, permission string) error {
	_, err := c.doJSON(ctx, http.MethodPut, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/collaborators/"+url.PathEscape(user), map[string]string{"permission": permission})
	return err
}

func (c *Client) GetCollaboratorPermission(ctx context.Context, owner, repo, user string) (string, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/collaborators/"+url.PathEscape(user)+"/permission", nil)
	if err != nil {
		return "", err
	}
	var result struct {
		Permission string `json:"permission"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", err
	}
	return result.Permission, nil
}

// TransferRepo moves an existing repository without changing its immutable ID.
func (c *Client) TransferRepo(ctx context.Context, owner, repo, newOwner string) (Repository, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/transfer", map[string]string{"new_owner": newOwner})
	if err != nil {
		return Repository{}, err
	}
	return parseRepo(resp)
}

func (c *Client) RenameRepo(ctx context.Context, owner, repo, newName string) (Repository, error) {
	resp, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), map[string]string{"name": newName})
	if err != nil {
		return Repository{}, err
	}
	return parseRepo(resp)
}
func (c *Client) RemoveCollaborator(ctx context.Context, owner, repo, user string) error {
	_, err := c.doJSON(ctx, http.MethodDelete, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/collaborators/"+url.PathEscape(user), nil)
	if isNotFound(err) {
		return nil
	}
	return err
}

// CreateRepo creates a new repository and fails if org/repo already exists.
// Use this when no durable ownership link exists for the repository.
func (c *Client) CreateRepo(ctx context.Context, org string, repo string) (Repository, error) {
	return c.CreateRepoWithVisibility(ctx, org, repo, false)
}

func (c *Client) CreateRepoWithVisibility(ctx context.Context, org, repo string, private bool) (Repository, error) {
	body := map[string]any{
		"name":      repo,
		"private":   private,
		"auto_init": false,
	}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(org)+"/repos", body)
	if err != nil {
		return Repository{}, fmt.Errorf("create unlinked repo %q/%q: %w", org, repo, err)
	}
	out, err := parseRepo(resp)
	if err != nil {
		return Repository{}, err
	}
	if out.Owner == "" {
		out.Owner = org
	}
	return out, nil
}

// EnsureRepo is idempotent and may accept an existing repository. Callers must
// use it only after a durable ownership link has been established.
func (c *Client) EnsureRepo(ctx context.Context, org string, repo string) (Repository, error) {
	return c.EnsureRepoWithVisibility(ctx, org, repo, false)
}

func (c *Client) EnsureRepoWithVisibility(ctx context.Context, org, repo string, private bool) (Repository, error) {
	existing, err := c.GetRepo(ctx, org, repo)
	if err == nil {
		return existing, nil
	}
	if !isNotFound(err) {
		return Repository{}, err
	}

	body := map[string]any{
		"name":      repo,
		"private":   private,
		"auto_init": false,
	}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(org)+"/repos", body)
	if err != nil {
		if isConflict(err) {
			return c.GetRepo(ctx, org, repo)
		}
		return Repository{}, err
	}

	out, err := parseRepo(resp)
	if err != nil {
		return Repository{}, err
	}
	if out.Owner == "" {
		out.Owner = org
	}
	return out, nil
}

func (c *Client) ArchiveRepo(ctx context.Context, org string, repo string) error {
	return c.SetRepoArchived(ctx, org, repo, true)
}

func (c *Client) SetRepoArchived(ctx context.Context, org, repo string, archived bool) error {
	_, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/repos/"+url.PathEscape(org)+"/"+url.PathEscape(repo), map[string]bool{"archived": archived})
	return err
}

func (c *Client) GetRepo(ctx context.Context, org string, repo string) (Repository, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/repos/"+url.PathEscape(org)+"/"+url.PathEscape(repo), nil)
	if err != nil {
		return Repository{}, err
	}

	return parseRepo(resp)
}

type NativePullRepairState interface {
	ClaimNativePullRepair(context.Context, int64) (bool, error)
	ResetNativePullRepair(context.Context, int64) error
	NativePullRepairRefused(context.Context, int64) (bool, error)
	RefuseNativePullRepair(context.Context, int64) error
}

func (c *Client) WithNativePullRepairState(state NativePullRepairState) *Client {
	c.pullRepairState = state
	return c
}

var ErrNativePullUnavailable = errors.New("repository cannot accept native pull requests")

func (c *Client) CheckPullRepository(ctx context.Context, owner, name string, id int64) (Repository, error) {
	if id <= 0 {
		return Repository{}, errors.New("missing native pull repository ID")
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/v1/repositories/"+fmt.Sprint(id), nil)
	if err != nil {
		return Repository{}, err
	}
	repo, err := parseRepo(raw)
	if err != nil {
		return Repository{}, err
	}
	if repo.ID != id || !strings.EqualFold(repo.Owner, owner) || !strings.EqualFold(repo.Name, name) {
		return Repository{}, errors.New("native pull repository placement changed")
	}
	if repo.Archived || repo.Mirror {
		return Repository{}, fmt.Errorf("%w: archived or mirror repository", ErrNativePullUnavailable)
	}
	return repo, nil
}

func (c *Client) resetNativePullRepair(ctx context.Context, id int64) error {
	if c.pullRepairState != nil {
		return c.pullRepairState.ResetNativePullRepair(ctx, id)
	}
	c.pullRepair.Delete(id)
	return nil
}

func (c *Client) claimNativePullRepair(ctx context.Context, id int64) (bool, error) {
	if c.pullRepairState != nil {
		return c.pullRepairState.ClaimNativePullRepair(ctx, id)
	}
	_, tried := c.pullRepair.LoadOrStore(id, false)
	return !tried, nil
}

func (c *Client) nativePullRepairRefused(ctx context.Context, id int64) (bool, error) {
	if c.pullRepairState != nil {
		return c.pullRepairState.NativePullRepairRefused(ctx, id)
	}
	v, _ := c.pullRepair.Load(id)
	return v == true, nil
}

func (c *Client) refuseNativePullRepair(ctx context.Context, id int64, reason string) error {
	if c.pullRepairState != nil {
		if err := c.pullRepairState.RefuseNativePullRepair(ctx, id); err != nil {
			return err
		}
	} else {
		c.pullRepair.Store(id, true)
	}
	return fmt.Errorf("%w: %s", ErrNativePullUnavailable, reason)
}

// ReconcilePullRepository lets Gitea verify the on-disk Git state before a
// native PR. Installing a signed branch directly does not run Gitea's first
// receive-pack hook, which normally clears the persisted empty flag.
func (c *Client) ReconcilePullRepository(ctx context.Context, owner, name string, id int64, beforeRepair func() error) error {
	get := func() (Repository, error) { return c.CheckPullRepository(ctx, owner, name, id) }
	repo, err := get()
	if err != nil {
		return err
	}
	if !repo.Empty {
		return c.resetNativePullRepair(ctx, id)
	}
	if !repo.PubliclyReadable() {
		return fmt.Errorf("%w: protected repository is marked empty", ErrNativePullUnavailable)
	}
	if beforeRepair != nil {
		if err := beforeRepair(); err != nil {
			return err
		}
	}
	claimed, err := c.claimNativePullRepair(ctx, id)
	if err != nil {
		return err
	}
	if !claimed {
		refused, err := c.nativePullRepairRefused(ctx, id)
		if err != nil {
			return err
		}
		if refused {
			return fmt.Errorf("%w: repository is still marked empty after a repair attempt", ErrNativePullUnavailable)
		}
		// A transport failure or crash is not proof of permanent refusal.
		// Only reread metadata after an uncertain attempt; do not resend the
		// mutating GET. A native repair can still make this work eligible.
		return errors.New("repository is still empty after an unconfirmed native repair")
	}
	// Gitea's repository home explicitly repairs the DB model for a formerly
	// empty repository with branches on disk. Use the configured backend,
	// never a repo-supplied URL, and do not follow the redirect or send a PAT.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/"+url.PathEscape(owner)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			return c.refuseNativePullRepair(ctx, id, fmt.Sprintf("reconciliation returned HTTP %d", resp.StatusCode))
		}
		return fmt.Errorf("Gitea repository reconciliation returned HTTP %d", resp.StatusCode)
	}
	repo, err = get()
	if err != nil {
		return err
	}
	if repo.Empty || !repo.PubliclyReadable() {
		return c.refuseNativePullRepair(ctx, id, "Gitea did not reconcile the public pull repository")
	}
	return c.resetNativePullRepair(ctx, id)
}

// GetUser looks up a Gitea user by login name. Returns HTTPError with 404 if not found.
func (c *Client) GetUser(ctx context.Context, login string) (User, error) {
	resp, err := c.doJSON(ctx, http.MethodGet, "/api/v1/users/"+url.PathEscape(login), nil)
	if err != nil {
		return User{}, err
	}
	return parseUser(resp)
}

// CreateIssue creates a Gitea issue in owner/repo.
func (c *Client) CreateIssue(ctx context.Context, owner string, repo string, title string, body string) (Issue, error) {
	payload := map[string]string{
		"title": title,
		"body":  body,
	}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/issues", payload)
	if err != nil {
		return Issue{}, err
	}
	return parseIssue(resp)
}

// CreatePullRequest creates a Gitea pull request in owner/repo.
func (c *Client) CreatePullRequest(ctx context.Context, owner string, repo string, head string, base string, title string, body string) (PullRequest, error) {
	payload := map[string]string{
		"head":  head,
		"base":  base,
		"title": title,
		"body":  body,
	}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/pulls", payload)
	if err != nil {
		return PullRequest{}, err
	}
	return parsePullRequest(resp)
}

var nativePullConflictIndex = regexp.MustCompile(`^pull request already exists for these targets \[id: [0-9]+, issue_id: ([0-9]+),`)

// RecoverNativePull checks the PR that Gitea identifies in a duplicate-create
// response. The error message is only an index hint; verify both sides of the
// returned PR against the expected physical repository and branch names.
func (c *Client) RecoverNativePull(ctx context.Context, owner, repo string, id int64, head, base string, conflict *HTTPError) (PullRequest, error) {
	var detail struct{ Message string }
	if err := json.Unmarshal([]byte(conflict.Body), &detail); err != nil {
		return PullRequest{}, conflict
	}
	match := nativePullConflictIndex.FindStringSubmatch(detail.Message)
	if len(match) != 2 {
		return PullRequest{}, conflict
	}
	index, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil || index <= 0 {
		return PullRequest{}, conflict
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/pulls/"+match[1], nil)
	if err != nil {
		return PullRequest{}, err
	}
	type branch struct {
		Label  string `json:"label"`
		Ref    string `json:"ref"`
		RepoID int64  `json:"repo_id"`
	}
	var existing struct {
		Head   branch
		Base   branch
		Merged bool `json:"merged"`
	}
	if err := json.Unmarshal(raw, &existing); err != nil {
		return PullRequest{}, err
	}
	pr, err := parsePullRequest(raw)
	if err != nil {
		return PullRequest{}, err
	}
	if pr.Index != index || existing.Merged || existing.Head.RepoID != id || existing.Base.RepoID != id || existing.Head.Label != head || existing.Base.Ref != base {
		return PullRequest{}, errors.New("native pull conflict does not match the expected repository and branches")
	}
	return pr, nil
}

// CreateIssueComment creates a comment on a Gitea issue or pull request index.
func (c *Client) CreateIssueComment(ctx context.Context, owner string, repo string, index int64, body string) (IssueComment, error) {
	payload := map[string]string{"body": body}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/issues/"+fmt.Sprint(index)+"/comments", payload)
	if err != nil {
		return IssueComment{}, err
	}
	return parseIssueComment(resp)
}

// SetIssueState updates a Gitea issue or pull request state ("open" or "closed").
func (c *Client) SetIssueState(ctx context.Context, owner string, repo string, index int64, state string) (Issue, error) {
	payload := map[string]string{"state": state}
	resp, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/issues/"+fmt.Sprint(index), payload)
	if err != nil {
		return Issue{}, err
	}
	return parseIssue(resp)
}

// AddIssueLabel applies an existing repository or organization label by name.
func (c *Client) AddIssueLabel(ctx context.Context, owner string, repo string, index int64, label string) error {
	payload := map[string]any{"labels": []string{label}}
	_, err := c.doJSON(ctx, http.MethodPost, "/api/v1/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/issues/"+fmt.Sprint(index)+"/labels", payload)
	return err
}

// RemoveIssueLabel removes a matching label from an issue or pull request.
func (c *Client) RemoveIssueLabel(ctx context.Context, owner string, repo string, index int64, label string) error {
	path := "/api/v1/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/issues/" + fmt.Sprint(index) + "/labels"
	resp, err := c.doJSON(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	var labels []Label
	if err := json.Unmarshal(resp, &labels); err != nil {
		return fmt.Errorf("decode Gitea issue labels: %w", err)
	}
	for _, current := range labels {
		if current.Name != label {
			continue
		}
		_, err := c.doJSON(ctx, http.MethodDelete, path+"/"+fmt.Sprint(current.ID), nil)
		return err
	}
	return nil
}

// DeleteBareRef deletes ref from a bare repository using git update-ref -d.
func DeleteBareRef(ctx context.Context, repoPath string, ref string) error {
	if repoPath == "" {
		return fmt.Errorf("repo path is required")
	}
	if !safeBareRefName.MatchString(ref) || strings.Contains(ref, "..") {
		return fmt.Errorf("unsafe ref name %q", ref)
	}
	out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "update-ref", "-d", ref).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("delete bare ref %s: %w: %s", ref, err, msg)
		}
		return fmt.Errorf("delete bare ref %s: %w", ref, err)
	}
	return nil
}

// CreateUser creates a new Gitea user with the given login, email, and password.
// The user is created with login_name matching login for local auth.
func (c *Client) CreateUser(ctx context.Context, login string, email string, password string) (User, error) {
	body := map[string]any{
		"login":                login,
		"username":             login,
		"email":                email,
		"password":             password,
		"must_change_password": false,
		"visibility":           "public",
	}
	resp, err := c.doJSON(ctx, http.MethodPost, "/api/v1/admin/users", body)
	if err != nil {
		return User{}, err
	}
	return parseUser(resp)
}

func (c *Client) getOrg(ctx context.Context, org string) ([]byte, error) {
	return c.doJSON(ctx, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(org), nil)
}

func (c *Client) doJSON(ctx context.Context, method string, path string, body any) ([]byte, error) {
	return c.do(ctx, method, path, body, "token "+c.adminToken())
}

// doJSONBasic authenticates with HTTP Basic (adminUser + admin token) for the
// endpoints Gitea gates behind reqBasicOrRevProxyAuth.
func (c *Client) doJSONBasic(ctx context.Context, method string, path string, body any) ([]byte, error) {
	return c.do(ctx, method, path, body, "Basic "+base64.StdEncoding.EncodeToString([]byte(c.adminUser+":"+c.adminToken())))
}

func (c *Client) do(ctx context.Context, method string, path string, body any, authorization string) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, payload)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", authorization)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}

	return nil, &HTTPError{StatusCode: resp.StatusCode, Body: string(raw)}
}

type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("gitea API status=%d body=%s", e.StatusCode, e.Body)
}

func parseIssue(resp []byte) (Issue, error) {
	var issue Issue
	if err := json.Unmarshal(resp, &issue); err != nil {
		return Issue{}, fmt.Errorf("decode gitea issue: %w", err)
	}
	if issue.Index == 0 && issue.Number != 0 {
		issue.Index = issue.Number
	}
	if issue.Number == 0 && issue.Index != 0 {
		issue.Number = issue.Index
	}
	return issue, nil
}

func parsePullRequest(resp []byte) (PullRequest, error) {
	var pr PullRequest
	if err := json.Unmarshal(resp, &pr); err != nil {
		return PullRequest{}, fmt.Errorf("decode gitea pull request: %w", err)
	}
	if pr.Index == 0 && pr.Number != 0 {
		pr.Index = pr.Number
	}
	if pr.Number == 0 && pr.Index != 0 {
		pr.Number = pr.Index
	}
	return pr, nil
}

func parseIssueComment(resp []byte) (IssueComment, error) {
	var comment IssueComment
	if err := json.Unmarshal(resp, &comment); err != nil {
		return IssueComment{}, fmt.Errorf("decode gitea issue comment: %w", err)
	}
	return comment, nil
}

func parseRepo(resp []byte) (Repository, error) {
	var raw struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		CloneURL string `json:"clone_url"`
		SSHURL   string `json:"ssh_url"`
		HTMLURL  string `json:"html_url"`
		Private  bool   `json:"private"`
		Internal bool   `json:"internal"`
		Archived bool   `json:"archived"`
		Empty    bool   `json:"empty"`
		Mirror   bool   `json:"mirror"`
		Owner    struct {
			UserName string `json:"username"`
		} `json:"owner"`
	}
	if err := json.Unmarshal(resp, &raw); err != nil {
		return Repository{}, fmt.Errorf("decode gitea repo: %w", err)
	}
	return Repository{
		ID:       raw.ID,
		Owner:    raw.Owner.UserName,
		Name:     raw.Name,
		CloneURL: raw.CloneURL,
		SSHURL:   raw.SSHURL,
		HTMLURL:  raw.HTMLURL,
		Private:  raw.Private,
		Internal: raw.Internal,
		Archived: raw.Archived,
		Empty:    raw.Empty,
		Mirror:   raw.Mirror,
	}, nil
}

func isNotFound(err error) bool {
	var e *HTTPError
	return errors.As(err, &e) && e.StatusCode == http.StatusNotFound
}

func isConflict(err error) bool {
	var e *HTTPError
	return errors.As(err, &e) && e.StatusCode == http.StatusConflict
}

func parseUser(resp []byte) (User, error) {
	var u User
	if err := json.Unmarshal(resp, &u); err != nil {
		return User{}, fmt.Errorf("decode gitea user: %w", err)
	}
	return u, nil
}

// IsNotFound reports whether the error is a 404 from the Gitea API.
func IsNotFound(err error) bool {
	return isNotFound(err)
}
