package reconcilers

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestBackendTLSPolicyReconcilerReconcile(t *testing.T) {
	now := time.Date(2025, time.December, 23, 15, 50, 0, 0, time.UTC)
	system := gwv1.WellKnownCACertificatesSystem
	var section gwv1.SectionName = "section"
	tests := []struct {
		name            string
		req             ctrl.Request
		policy          *gwv1.BackendTLSPolicy
		wantErr         error
		wantUpsertCalls []testutil.UpsertBackendPolicyArgs
		wantDeleteCalls []testutil.DeleteBackendPolicyArgs
	}{
		{
			name: "system CA policy",
			req: ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      "backend",
					Namespace: "default",
				},
			},
			policy: &gwv1.BackendTLSPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "backend",
					Namespace:         "default",
					CreationTimestamp: metav1.NewTime(now),
				},
				Spec: gwv1.BackendTLSPolicySpec{
					Validation: gwv1.BackendTLSPolicyValidation{
						WellKnownCACertificates: &system,
						Hostname:                "example.com",
					},
					TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "svc",
								Kind:  "Service",
								Group: "core",
							},
							SectionName: &section,
						},
					},
				},
			},
			wantUpsertCalls: []testutil.UpsertBackendPolicyArgs{
				{
					DeleteBackendPolicyArgs: testutil.DeleteBackendPolicyArgs{
						Namespace: "default",
						Name:      "backend",
					},
					Policy: tls.BackendTLSPolicy{
						CreatedAt: now,
						TargetRefs: sets.NewSimpleSetOf(tls.TargetRef{
							Namespace:   "default",
							Name:        "svc",
							Kind:        "Service",
							Group:       "core",
							SectionName: "section",
						}),
						CACertificates:        sets.NewSimpleSet[tls.CACertificateRef](),
						UseSystemCertificates: true,
						Hostname:              "example.com",
						SubjectAltNames:       sets.NewSimpleSet[string](),
					},
				},
			},
		},
		{
			name: "custom CA  with custom namespace",
			req: ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      "backend",
					Namespace: "custom",
				},
			},
			policy: &gwv1.BackendTLSPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "backend",
					Namespace:         "custom",
					CreationTimestamp: metav1.NewTime(now),
				},
				Spec: gwv1.BackendTLSPolicySpec{
					Validation: gwv1.BackendTLSPolicyValidation{
						Hostname: "example.com",
						CACertificateRefs: []gwv1.LocalObjectReference{
							{
								Group: "core",
								Kind:  "Secret",
								Name:  "ca-secret",
							},
							{
								Group: "core",
								Kind:  "ConfigMap",
								Name:  "ca-configmap",
							},
						},
					},
					TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "svc",
								Kind:  "Service",
								Group: "core",
							},
						},
					},
				},
			},
			wantUpsertCalls: []testutil.UpsertBackendPolicyArgs{
				{
					DeleteBackendPolicyArgs: testutil.DeleteBackendPolicyArgs{
						Namespace: "custom",
						Name:      "backend",
					},
					Policy: tls.BackendTLSPolicy{
						CreatedAt: now,
						TargetRefs: sets.NewSimpleSetOf(tls.TargetRef{
							Namespace:   "custom",
							Name:        "svc",
							Kind:        "Service",
							Group:       "core",
							SectionName: "",
						}),
						CACertificates: sets.NewSimpleSetOf(
							tls.CACertificateRef{Group: "core", Kind: "Secret", Name: "ca-secret", Namespace: "custom"},
							tls.CACertificateRef{Group: "core", Kind: "ConfigMap", Name: "ca-configmap", Namespace: "custom"},
						),
						Hostname:        "example.com",
						SubjectAltNames: sets.NewSimpleSet[string](),
					},
				},
			},
		},
		{
			name: "system CA policy, SANs varying hostname and URI",
			req: ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      "backend",
					Namespace: "default",
				},
			},
			policy: &gwv1.BackendTLSPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "backend",
					Namespace:         "default",
					CreationTimestamp: metav1.NewTime(now),
				},
				Spec: gwv1.BackendTLSPolicySpec{
					Validation: gwv1.BackendTLSPolicyValidation{
						WellKnownCACertificates: &system,
						Hostname:                "example.com",
						SubjectAltNames: []gwv1.SubjectAltName{
							{
								Type:     gwv1.HostnameSubjectAltNameType,
								Hostname: "foo.bar.example.com",
							},
							{
								Type: gwv1.URISubjectAltNameType,
								URI:  "protocol://svc",
							},
							{
								Type:     gwv1.HostnameSubjectAltNameType,
								Hostname: "bar.example.com",
								// We should ignore the URI field due to the
								// type
								URI: "protocol2://svc",
							},
							{
								// This hostname is repeated, it should only
								// appear once in our resultant set.
								Type:     gwv1.HostnameSubjectAltNameType,
								Hostname: "foo.bar.example.com",
							},
						},
					},
					TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "svc",
								Kind:  "Service",
								Group: "core",
							},
						},
					},
				},
			},
			wantUpsertCalls: []testutil.UpsertBackendPolicyArgs{
				{
					DeleteBackendPolicyArgs: testutil.DeleteBackendPolicyArgs{
						Namespace: "default",
						Name:      "backend",
					},
					Policy: tls.BackendTLSPolicy{
						CreatedAt: now,
						TargetRefs: sets.NewSimpleSetOf(tls.TargetRef{
							Namespace: "default",
							Name:      "svc",
							Kind:      "Service",
							Group:     "core",
						}),
						CACertificates:        sets.NewSimpleSet[tls.CACertificateRef](),
						UseSystemCertificates: true,
						Hostname:              "example.com",
						SubjectAltNames:       sets.NewSimpleSetOf("foo.bar.example.com", "protocol://svc", "bar.example.com"),
					},
				},
			},
		},
		{
			name: "policy not found",
			req: ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      "backend",
					Namespace: "default",
				},
			},
			wantDeleteCalls: []testutil.DeleteBackendPolicyArgs{
				{
					Name:      "backend",
					Namespace: "default",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			gwv1.Install(scheme)
			tlsMgr := testutil.NewFakeBackendTLSManager().(*testutil.FakeBackendTLSManager)
			builder := fake.NewClientBuilder().
				WithScheme(scheme)
			if tc.policy != nil {
				builder.WithObjects(tc.policy)
			}
			cl := builder.Build()
			r := NewBackendTLSPolicyReconciler(cl, logr.Discard(), tlsMgr)

			_, err := r.Reconcile(t.Context(), tc.req)

			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf(`wanted error [%v], got nothing`, tc.wantErr)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf(`err = %+v, wanted %+v`, err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if tc.wantUpsertCalls != nil {
				if !slices.EqualFunc(tlsMgr.UpsertBackendCalls, tc.wantUpsertCalls, func(a, b testutil.UpsertBackendPolicyArgs) bool {
					return a.DeleteBackendPolicyArgs == b.DeleteBackendPolicyArgs && a.Policy.Equal(b.Policy)
				}) {
					t.Fatalf(`upsert calls = %+v, wanted %+v`, tlsMgr.UpsertBackendCalls, tc.wantUpsertCalls)
				}
			}
			if tc.wantDeleteCalls != nil {
				if !slices.Equal(tlsMgr.DeleteBackendCalls, tc.wantDeleteCalls) {
					t.Fatalf(`delete calls = %+v, wanted %+v`, tlsMgr.DeleteBackendCalls, tc.wantDeleteCalls)
				}
			}
		})
	}
}
