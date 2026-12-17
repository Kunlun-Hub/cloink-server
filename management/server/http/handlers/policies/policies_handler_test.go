package policies

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/mock_server"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/status"
)

func initPoliciesTestData(policies ...*types.Policy) *handler {
	testPolicies := make(map[string]*types.Policy, len(policies))
	for _, policy := range policies {
		testPolicies[policy.ID] = policy
	}
	return &handler{
		accountManager: &mock_server.MockAccountManager{
			GetPolicyFunc: func(_ context.Context, _, policyID, _ string) (*types.Policy, error) {
				policy, ok := testPolicies[policyID]
				if !ok {
					return nil, status.Errorf(status.NotFound, "policy not found")
				}
				return policy, nil
			},
			SavePolicyFunc: func(_ context.Context, _, _ string, policy *types.Policy, create bool) (*types.Policy, error) {
				if !strings.HasPrefix(policy.ID, "id-") {
					policy.ID = "id-was-set"
					policy.Rules[0].ID = "id-was-set"
				}
				return policy, nil
			},
			GetAllGroupsFunc: func(ctx context.Context, accountID, userID string) ([]*types.Group, error) {
				return []*types.Group{{ID: "F"}, {ID: "G"}}, nil
			},
			GetAccountByIDFunc: func(ctx context.Context, accountID string, userID string) (*types.Account, error) {
				user := types.NewAdminUser(userID)
				return &types.Account{
					Id:     accountID,
					Domain: "hotmail.com",
					Policies: []*types.Policy{
						{ID: "id-existed"},
					},
					Groups: map[string]*types.Group{
						"F": {ID: "F"},
						"G": {ID: "G"},
					},
					Users: map[string]*types.User{
						"test_user": user,
					},
				}, nil
			},
		},
	}
}

func TestPoliciesGetPolicy(t *testing.T) {
	tt := []struct {
		name           string
		expectedStatus int
		expectedBody   bool
		requestType    string
		requestPath    string
		requestBody    io.Reader
	}{
		{
			name:           "getPolicy OK",
			expectedBody:   true,
			requestType:    http.MethodGet,
			requestPath:    "/api/policies/idofthepolicy",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "getPolicy not found",
			requestType:    http.MethodGet,
			requestPath:    "/api/policies/notexists",
			expectedStatus: http.StatusNotFound,
		},
	}

	policy := &types.Policy{
		ID:   "idofthepolicy",
		Name: "Rule",
		Rules: []*types.PolicyRule{
			{ID: "idoftherule", Name: "Rule"},
		},
	}

	p := initPoliciesTestData(policy)

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(tc.requestType, tc.requestPath, tc.requestBody)
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
				UserId:    "test_user",
				Domain:    "hotmail.com",
				AccountId: "test_id",
			})

			router := mux.NewRouter()
			router.HandleFunc("/api/policies/{policyId}", p.getPolicy).Methods("GET")
			router.ServeHTTP(recorder, req)

			res := recorder.Result()
			defer res.Body.Close()

			if status := recorder.Code; status != tc.expectedStatus {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tc.expectedStatus)
				return
			}

			if !tc.expectedBody {
				return
			}

			content, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("I don't know what I expected; %v", err)
			}

			var got api.Policy
			if err = json.Unmarshal(content, &got); err != nil {
				t.Fatalf("Sent content is not in correct json format; %v", err)
			}

			assert.Equal(t, *got.Id, policy.ID)
			assert.Equal(t, got.Name, policy.Name)
		})
	}
}

func TestPoliciesWritePolicy(t *testing.T) {
	str := func(s string) *string { return &s }
	emptyString := ""
	tt := []struct {
		name           string
		expectedStatus int
		expectedBody   bool
		expectedPolicy *api.Policy
		requestType    string
		requestPath    string
		requestBody    io.Reader
	}{
		{
			name:        "WritePolicy POST OK",
			requestType: http.MethodPost,
			requestPath: "/api/policies",
			requestBody: bytes.NewBuffer(
				[]byte(`{
                    "Name":"Default POSTed Policy",
                    "Rules":[
                        {
                            "Name":"Default POSTed Policy",
                            "Description": "Description",
                            "Protocol": "tcp",
                            "Action": "accept",
                            "Bidirectional":true,
							"Sources": ["F"],
							"Destinations": ["G"]
                        }
                ]}`)),
			expectedStatus: http.StatusOK,
			expectedBody:   true,
			expectedPolicy: &api.Policy{
				Id:          str("id-was-set"),
				Name:        "Default POSTed Policy",
				Description: &emptyString,
				Rules: []api.PolicyRule{
					{
						Id:            str("id-was-set"),
						Name:          "Default POSTed Policy",
						Description:   str("Description"),
						Protocol:      "tcp",
						Action:        "accept",
						Bidirectional: true,
						Sources:       &[]api.GroupMinimum{{Id: "F"}},
						Destinations:  &[]api.GroupMinimum{{Id: "G"}},
					},
				},
			},
		},
		{
			name:        "WritePolicy POST user lists OK",
			requestType: http.MethodPost,
			requestPath: "/api/policies",
			requestBody: bytes.NewBuffer(
				[]byte(`{
                    "Name":"User Policy",
                    "Rules":[
                        {
                            "Name":"User Policy",
                            "Protocol": "tcp",
                            "Action": "accept",
                            "Bidirectional":false,
							"Sources": ["F"],
							"sources_users": ["user-1", "user-2"],
							"Destinations": ["G"],
							"destinations_users": ["user-3"]
                        }
                ]}`)),
			expectedStatus: http.StatusOK,
			expectedBody:   true,
			expectedPolicy: &api.Policy{
				Id:          str("id-was-set"),
				Name:        "User Policy",
				Description: &emptyString,
				Rules: []api.PolicyRule{
					{
						Id:                str("id-was-set"),
						Name:              "User Policy",
						Description:       &emptyString,
						Protocol:          "tcp",
						Action:            "accept",
						Bidirectional:     false,
						Sources:           &[]api.GroupMinimum{{Id: "F"}},
						SourcesUsers:      &[]string{"user-1", "user-2"},
						Destinations:      &[]api.GroupMinimum{{Id: "G"}},
						DestinationsUsers: &[]string{"user-3"},
					},
				},
			},
		},
		{
			name:        "WritePolicy POST Invalid Name",
			requestType: http.MethodPost,
			requestPath: "/api/policies",
			requestBody: bytes.NewBuffer(
				[]byte(`{"Name":""}`)),
			expectedStatus: http.StatusUnprocessableEntity,
			expectedBody:   false,
		},
		{
			name:        "WritePolicy PUT OK",
			requestType: http.MethodPut,
			requestPath: "/api/policies/id-existed",
			requestBody: bytes.NewBuffer(
				[]byte(`{
                    "ID": "id-existed",
                    "Name":"Default POSTed Policy",
                    "Rules":[
                        {
                            "ID": "id-existed",
                            "Name":"Default POSTed Policy",
                            "Description": "Description",
                            "Protocol": "tcp",
                            "Action": "accept",
                            "Bidirectional":true,
							"Sources": ["F"],
							"Destinations": ["F"]
                        }
                ]}`)),
			expectedStatus: http.StatusOK,
			expectedBody:   true,
			expectedPolicy: &api.Policy{
				Id:          str("id-existed"),
				Name:        "Default POSTed Policy",
				Description: &emptyString,
				Rules: []api.PolicyRule{
					{
						Id:            str("id-existed"),
						Name:          "Default POSTed Policy",
						Description:   str("Description"),
						Protocol:      "tcp",
						Action:        "accept",
						Bidirectional: true,
						Sources:       &[]api.GroupMinimum{{Id: "F"}},
						Destinations:  &[]api.GroupMinimum{{Id: "F"}},
					},
				},
			},
		},
		{
			name:        "WritePolicy PUT user lists OK",
			requestType: http.MethodPut,
			requestPath: "/api/policies/id-existed",
			requestBody: bytes.NewBuffer(
				[]byte(`{
                    "ID": "id-existed",
                    "Name":"Updated User Policy",
                    "Rules":[
                        {
                            "ID": "id-existed",
                            "Name":"Updated User Policy",
                            "Protocol": "all",
                            "Action": "accept",
                            "Bidirectional":false,
							"Sources": ["F"],
							"sources_users": ["user-1"],
							"Destinations": ["G"],
							"destinations_users": ["user-2"]
                        }
                ]}`)),
			expectedStatus: http.StatusOK,
			expectedBody:   true,
			expectedPolicy: &api.Policy{
				Id:          str("id-existed"),
				Name:        "Updated User Policy",
				Description: &emptyString,
				Rules: []api.PolicyRule{
					{
						Id:                str("id-existed"),
						Name:              "Updated User Policy",
						Description:       &emptyString,
						Protocol:          "all",
						Action:            "accept",
						Bidirectional:     false,
						Sources:           &[]api.GroupMinimum{{Id: "F"}},
						SourcesUsers:      &[]string{"user-1"},
						Destinations:      &[]api.GroupMinimum{{Id: "G"}},
						DestinationsUsers: &[]string{"user-2"},
					},
				},
			},
		},
		{
			name:        "WritePolicy PUT Invalid Name",
			requestType: http.MethodPut,
			requestPath: "/api/policies/id-existed",
			requestBody: bytes.NewBuffer(
				[]byte(`{"ID":"id-existed","Name":"","Rules":[{"ID":"id-existed"}]}`)),
			expectedStatus: http.StatusUnprocessableEntity,
		},
	}

	p := initPoliciesTestData(&types.Policy{
		ID:   "id-existed",
		Name: "Default POSTed Rule",
		Rules: []*types.PolicyRule{
			{
				ID:            "id-existed",
				Name:          "Default POSTed Rule",
				Bidirectional: true,
			},
		},
	})

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(tc.requestType, tc.requestPath, tc.requestBody)
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
				UserId:    "test_user",
				Domain:    "hotmail.com",
				AccountId: "test_id",
			})

			router := mux.NewRouter()
			router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
			router.HandleFunc("/api/policies/{policyId}", p.updatePolicy).Methods("PUT")
			router.ServeHTTP(recorder, req)

			res := recorder.Result()
			defer res.Body.Close()

			content, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("I don't know what I expected; %v", err)
				return
			}

			if status := recorder.Code; status != tc.expectedStatus {
				t.Errorf("handler returned wrong status code: got %v want %v, content: %s",
					status, tc.expectedStatus, string(content))
				return
			}

			if !tc.expectedBody {
				return
			}

			expected, err := json.Marshal(tc.expectedPolicy)
			if err != nil {
				t.Fatalf("marshal expected policy: %v", err)
				return
			}

			assert.Equal(t, strings.Trim(string(content), " \n"), string(expected), "content mismatch")
		})
	}
}

func TestPoliciesWritePolicy_UserOnlySides(t *testing.T) {
	p := initPoliciesTestData()

	body := `{
        "Name":"User only policy",
        "Rules":[{
            "Name":"User only rule",
            "Protocol":"all",
            "Action":"accept",
            "Bidirectional":false,
            "sources_users":["user-1"],
            "destinations_users":["user-2"]
        }]
    }`

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(body))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "test_user",
		Domain:    "hotmail.com",
		AccountId: "test_id",
	})

	router := mux.NewRouter()
	router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
	router.ServeHTTP(recorder, req)

	res := recorder.Result()
	defer res.Body.Close()

	assert.Equal(t, http.StatusOK, recorder.Code)

	var policy api.Policy
	assert.NoError(t, json.NewDecoder(res.Body).Decode(&policy))
	if assert.Len(t, policy.Rules, 1) {
		assert.Equal(t, []string{"user-1"}, *policy.Rules[0].SourcesUsers)
		assert.Equal(t, []string{"user-2"}, *policy.Rules[0].DestinationsUsers)
	}
}

func TestPoliciesWritePolicy_EmptyUserListsOmittedFromResponse(t *testing.T) {
	p := initPoliciesTestData()
	body := `{
        "Name":"Empty user lists",
        "Rules":[{
            "Name":"Groups only",
            "Protocol":"all",
            "Action":"accept",
            "Bidirectional":false,
            "Sources":["F"],
            "sources_users":[],
            "Destinations":["G"],
            "destinations_users":[]
        }]
    }`

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(body))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "test_user",
		Domain:    "hotmail.com",
		AccountId: "test_id",
	})

	router := mux.NewRouter()
	router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
	router.ServeHTTP(recorder, req)

	res := recorder.Result()
	defer res.Body.Close()
	content, err := io.ReadAll(res.Body)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.NotContains(t, string(content), "sources_users")
	assert.NotContains(t, string(content), "destinations_users")
}

func TestPoliciesWritePolicy_PeerResourceWithGroupsAllowed(t *testing.T) {
	p := initPoliciesTestData()
	body := `{
        "Name":"Peer resource union",
        "Rules":[{
            "Name":"Union rule",
            "Protocol":"all",
            "Action":"accept",
            "Bidirectional":false,
            "Sources":["F"],
            "sourceResource":{"id":"peer-1","type":"peer"},
            "Destinations":["G"],
            "destinationResource":{"id":"peer-2","type":"peer"}
        }]
    }`

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(body))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "test_user",
		Domain:    "hotmail.com",
		AccountId: "test_id",
	})

	router := mux.NewRouter()
	router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
	router.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusOK, recorder.Code)
	var policy api.Policy
	assert.NoError(t, json.NewDecoder(recorder.Body).Decode(&policy))
	if assert.Len(t, policy.Rules, 1) {
		assert.Equal(t, &api.Resource{Id: "peer-1", Type: api.ResourceTypePeer}, policy.Rules[0].SourceResource)
		assert.Equal(t, &api.Resource{Id: "peer-2", Type: api.ResourceTypePeer}, policy.Rules[0].DestinationResource)
		assert.Equal(t, &[]api.GroupMinimum{{Id: "F"}}, policy.Rules[0].Sources)
	}
}

func TestPoliciesWritePolicy_NonPeerResourceCombinationRejected(t *testing.T) {
	tests := []struct {
		name string
		rule string
	}{
		{
			name: "source resource with groups",
			rule: `{"Name":"r","Protocol":"all","Action":"accept","Sources":["F"],"sourceResource":{"id":"res-1","type":"host"},"Destinations":["G"]}`,
		},
		{
			name: "source resource with users",
			rule: `{"Name":"r","Protocol":"all","Action":"accept","sources_users":["user-1"],"sourceResource":{"id":"res-1","type":"host"},"Destinations":["G"]}`,
		},
		{
			name: "destination resource with groups",
			rule: `{"Name":"r","Protocol":"all","Action":"accept","Sources":["F"],"destinations":["G"],"destinationResource":{"id":"res-1","type":"domain"}}`,
		},
		{
			name: "destination resource with users",
			rule: `{"Name":"r","Protocol":"all","Action":"accept","Sources":["F"],"destinations_users":["user-1"],"destinationResource":{"id":"res-1","type":"subnet"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := initPoliciesTestData()
			body := `{"Name":"Invalid resource union","Rules":[` + tt.rule + `]}`
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
				UserId:    "test_user",
				Domain:    "hotmail.com",
				AccountId: "test_id",
			})

			router := mux.NewRouter()
			router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
			router.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
		})
	}
}

func TestPoliciesWritePolicy_SSHAuthorizedGroupsWithSourceUsersRejected(t *testing.T) {
	p := initPoliciesTestData()
	body := `{
        "Name":"SSH users with groups map",
        "Rules":[{
            "Name":"SSH rule",
            "Protocol":"netbird-ssh",
            "Action":"accept",
            "Bidirectional":false,
            "sources_users":["user-1"],
            "Destinations":["G"],
            "authorized_groups":{"G":["root"]}
        }]
    }`

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(body))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{
		UserId:    "test_user",
		Domain:    "hotmail.com",
		AccountId: "test_id",
	})

	router := mux.NewRouter()
	router.HandleFunc("/api/policies", p.createPolicy).Methods("POST")
	router.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusUnprocessableEntity, recorder.Code)
}
