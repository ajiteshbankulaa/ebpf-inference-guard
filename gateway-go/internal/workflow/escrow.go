package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const TaskQueue = "escrow-tasks"

type EscrowInput struct {
	JobID       string `json:"job_id"`
	BuyerID     string `json:"buyer_id"`
	ProviderID  string `json:"provider_id"`
	Model       string `json:"model"`
	Prompt      string `json:"prompt"`
	MaxTokens   int    `json:"max_tokens"`
	AmountCents int64  `json:"amount_cents"`
}

type EscrowResult struct {
	JobID          string `json:"job_id"`
	Status         string `json:"status"`
	ProviderOutput string `json:"provider_output,omitempty"`
}

type Activities struct {
	Client    *http.Client
	LedgerURL string
}

func (a *Activities) postJSON(ctx context.Context, url, idemKey string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	res, err := a.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		return fmt.Errorf("POST %s returned %d: %s", url, res.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (a *Activities) DiscoverProvider(ctx context.Context, providerID string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.LedgerURL+"/api/v1/agents/"+providerID, nil)
	if err != nil {
		return "", err
	}
	res, err := a.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("provider lookup %s returned %d", providerID, res.StatusCode)
	}
	var agent struct {
		Status      string `json:"status"`
		EndpointURL string `json:"endpoint_url"`
	}
	if err := json.NewDecoder(res.Body).Decode(&agent); err != nil {
		return "", err
	}
	if agent.Status != "active" || agent.EndpointURL == "" {
		return "", fmt.Errorf("provider %s inactive or missing endpoint_url", providerID)
	}
	return agent.EndpointURL, nil
}

func (a *Activities) HoldEscrow(ctx context.Context, in EscrowInput) error {
	return a.postJSON(ctx, a.LedgerURL+"/api/v1/escrow/hold", "hold-"+in.JobID, map[string]any{
		"job_id": in.JobID, "buyer_id": in.BuyerID, "provider_id": in.ProviderID, "amount_cents": in.AmountCents,
	}, nil)
}

func (a *Activities) InvokeProvider(ctx context.Context, endpointURL string, in EscrowInput) (string, error) {
	var out struct {
		Output string `json:"output"`
	}
	err := a.postJSON(ctx, endpointURL+"/infer", "", map[string]any{
		"job_id": in.JobID, "model": in.Model, "prompt": in.Prompt, "max_tokens": in.MaxTokens,
	}, &out)
	return out.Output, err
}

func (a *Activities) ReleaseEscrow(ctx context.Context, jobID string) error {
	return a.postJSON(ctx, a.LedgerURL+"/api/v1/escrow/release", "release-"+jobID, map[string]any{"job_id": jobID}, nil)
}

func (a *Activities) SlashEscrow(ctx context.Context, jobID string) error {
	return a.postJSON(ctx, a.LedgerURL+"/api/v1/escrow/slash", "slash-"+jobID, map[string]any{"job_id": jobID}, nil)
}

func EscrowWorkflow(ctx workflow.Context, in EscrowInput) (EscrowResult, error) {
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Second,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 2},
	})
	var act *Activities
	var endpoint string
	if err := workflow.ExecuteActivity(ctx, act.DiscoverProvider, in.ProviderID).Get(ctx, &endpoint); err != nil {
		return EscrowResult{}, err
	}
	if err := workflow.ExecuteActivity(ctx, act.HoldEscrow, in).Get(ctx, nil); err != nil {
		return EscrowResult{}, err
	}
	var output string
	if err := workflow.ExecuteActivity(ctx, act.InvokeProvider, endpoint, in).Get(ctx, &output); err != nil {
		// Saga compensation: refund buyer & slash disputed escrow on provider failure
		if slashErr := workflow.ExecuteActivity(ctx, act.SlashEscrow, in.JobID).Get(ctx, nil); slashErr != nil {
			return EscrowResult{}, slashErr
		}
		return EscrowResult{JobID: in.JobID, Status: "SLASHED"}, nil
	}
	if err := workflow.ExecuteActivity(ctx, act.ReleaseEscrow, in.JobID).Get(ctx, nil); err != nil {
		return EscrowResult{}, err
	}
	return EscrowResult{JobID: in.JobID, Status: "RELEASED", ProviderOutput: output}, nil
}
