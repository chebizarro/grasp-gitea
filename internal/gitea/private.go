package gitea

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

func (c *Client) SetRepoPrivate(ctx context.Context, org, repo string) error {
	_, err := c.doJSON(ctx, http.MethodPatch, "/api/v1/repos/"+url.PathEscape(org)+"/"+url.PathEscape(repo), map[string]bool{"private": true})
	return err
}

// SealPublicRepositories drains page one: every successful PATCH removes a
// row from this list. Using a moving offset would skip still-public rows.
func (c *Client) SealPublicRepositories(ctx context.Context) error {
	for {
		raw, err := c.doJSON(ctx, http.MethodGet, "/api/v1/repos/search?is_private=false&limit=50&page=1", nil)
		if err != nil {
			return err
		}
		var page struct {
			Data []json.RawMessage `json:"data"`
			OK   bool              `json:"ok"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		if !page.OK {
			return errors.New("Gitea repository enumeration failed")
		}
		if len(page.Data) == 0 {
			return nil
		}
		for _, item := range page.Data {
			repo, err := parseRepo(item)
			if err != nil || repo.Owner == "" || repo.Name == "" || repo.ID <= 0 {
				return errors.New("invalid Gitea repository identity during privacy reconciliation")
			}
			if err := c.SetRepoPrivate(ctx, repo.Owner, repo.Name); err != nil {
				return err
			}
			sealed, err := c.GetRepo(ctx, repo.Owner, repo.Name)
			if err != nil || sealed.ID != repo.ID || !sealed.Private {
				return errors.New("Gitea did not confirm repository privacy")
			}
		}
	}
}
