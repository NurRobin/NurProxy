//go:build linux

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestManagedApplyCompilationOrderIsStable plans one unchanged intent again
// and again. The plan hash covers the order of the files, and the helper
// compiles anew before it executes, so an order that differs between two runs
// refuses the plan as stale. The intent has every class of written file: many
// certificates (they come out of a map), a basic-auth file and error pages.
func TestManagedApplyCompilationOrderIsStable(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	base := intent.Routes[0]
	var routes []proxymodel.RouteIntent
	var bundles []proxymodel.CertBundle
	intent.Resources, intent.CertificateKeep = nil, nil
	for i := range 17 {
		host := fmt.Sprintf("app%02d.example.com", i)
		route := base
		route.ArtifactID = fmt.Sprintf("domain-%02d", i)
		route.Route.Host = host
		route.Route.TLS.Policy = proxymodel.TLSPolicyCentral
		if i == 8 {
			route.Route.BasicAuth = &proxymodel.BasicAuth{Username: "operator", PasswordHash: testAuthHash}
		}
		routes = append(routes, route)
		cert, key := managedTestCertificate(t, host)
		bundles = append(bundles, proxymodel.CertBundle{Host: host, CertPEM: string(cert), KeyPEM: string(key)})
		intent.Resources = append(intent.Resources, route.ArtifactID, helperprotocol.CertificateResourceID(host))
		intent.CertificateKeep = append(intent.CertificateKeep, host)
	}
	intent.Routes = helperprotocol.NormalizeManagedIntentSet(proxymodel.IntentSet{Intents: routes}).Intents
	artifacts, err := helperprotocol.CertificateArtifacts(bundles)
	if err != nil {
		t.Fatal(err)
	}
	intent.Artifacts = artifacts
	data := map[string]string{}
	for _, bundle := range bundles {
		data["certificate "+bundle.Host], data["source_key "+bundle.Host] = bundle.CertPEM, bundle.KeyPEM
	}
	for _, artifact := range artifacts {
		name, err := helperprotocol.StagedArtifactFileName(artifact)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(action.layout.StagingDir, intent.OperationID, name)
		if err := os.WriteFile(path, []byte(data[artifact.Kind+" "+artifact.Name]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	intent = withErrorPage(intent, errorPageTestHTML)

	compilation, err := action.compile(intent)
	if err != nil {
		t.Fatal(err)
	}
	classes := map[string]int{}
	for _, file := range compilation.Files {
		classes[file.Class]++
	}
	if classes["secret"] != 34 || classes["auth"] != 1 || classes["errorpage"] != 1 || classes["vhost"] != 17 {
		t.Fatalf("the intent does not cover every file class: %v", classes)
	}

	material, err := action.Plan(context.Background(), intent)
	if err != nil {
		t.Fatal(err)
	}
	plan := helperprotocol.ManagedApplyPlan{OperationID: intent.OperationID, CustomPolicyVersion: material.CustomPolicyVersion}
	for run := range 200 {
		executionHash, fingerprint, err := action.Rediscover(context.Background(), plan, intent)
		if err != nil {
			t.Fatal(err)
		}
		if executionHash != material.ExecutionPlanHash || fingerprint != material.ResourceFingerprint {
			t.Fatalf("run %d: the unchanged intent compiled to another plan", run)
		}
	}
}
