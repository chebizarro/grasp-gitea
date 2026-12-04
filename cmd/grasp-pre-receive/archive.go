package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func checkRepositoryPushAccess(ctx context.Context, pubkey, repoID string) error {
	token, err := os.ReadFile(envOrDefault("GRASP_HOOK_ADMIN_TOKEN_FILE", "/run/secrets/grasp-admin-api-token"))
	if err != nil || strings.TrimSpace(string(token)) == "" {
		return errors.New("repository access: hook credential unavailable")
	}
	adminURL := strings.TrimRight(envOrDefault("GRASP_HOOK_ADMIN_URL", "http://grasp-bridge:8090"), "/")
	gitDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("repository access: locate Git directory: %w", err)
	}
	repo, ok := strings.CutSuffix(filepath.Base(gitDir), ".git")
	if !ok || repo == "" {
		return errors.New("repository access: expected a bare Gitea repository")
	}
	endpoint := adminURL + "/repository-state/push-access?" + url.Values{"pubkey": {pubkey}, "repo_id": {repoID}, "owner": {filepath.Base(filepath.Dir(gitDir))}, "repo": {repo}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("repository access request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("repository access unavailable: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return errors.New("repository is not writable")
	}
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("repository access unavailable: status %d", response.StatusCode)
	}
	return nil
}
