/*
    Rewrites of the AST to support partially-unknown attributes of simple values, when Cedar TPE only supports that through entity references.

    The attributes that can be partially unknown of resources are:
    Of k8s::Resource:
    - (simple) resource.apiGroup                (during SubjectAccessReviews for *)
    - (simple) resource.resourceCombined        (during SubjectAccessReviews for *)
    - (simple) resource.name                    (during SubjectAccessReviews for *, or list/watch/deletecollection without fieldSelector .metadata.name)
    - (entityref) resource.namespace            (during SubjectAccessReviews for *, or cluster-wide list/watch/deletecollection for a namespaced resource)

    Of typed resources, e.g. core::secrets:
    - (simple) resource.name                    (during list/watch/deletecollection (without fieldSelector .metadata.name), and creates)
    - (entityref) resource.namespace            (during cluster-wide list/watch/deletecollection (without fieldSelector .metadata.namespace) for a namespaced resource)
      Note: Kubernetes disallows POST /api/v1/pods, i.e. a cluster-wide create request for a namespaced resource, so we always have the
      namespace available for creates if applicable.
    - (entityref) resource.request              (during create/update/patch requests)
    - (entityref) resource.stored               (during update/patch/delete/deletecollection requests)

    We will thus:
    - For each entity that is a resource accessible from some action in the Cedar k8s namespace, which also has the
      attribute resource.apiGroup, resource.resourceCombined, and resource.name, we will create a new entityref




    For the general case, if we have a policy which:
    - is relevant both in a request environment which this code cares about (i.e. has a resource type which is rewritten)
        and in a request environment which is not rewritten, and
    - actually references the rewritten value, e.g. resource.apiGroup
    - then we need to guard the change with an "if" statement as follows:
        resource.apiGroup => if (resource is k8s::Resource || resource is core::secrets) { resource.apiGroup.value } else { resource.apiGroup }
        (or the other way, depending on which set of resource types is bigger)
    - This means that the policy will typecheck afterwards in our rewritten policies, as well as all other ones.

    If a policy does not match any request environments that are NOT rewritten, then we can remove the if statement and just substitute
      resource.apiGroup => resource.apiGroup.value

    In our case, we will rewrite the same fields for all resource types, and we can enforce the invariant that policies cannot apply to
      any non-rewritten resource types for now.
*/

mod err;
mod policyset;
mod residual;
mod schema;

pub use err::*;
pub use policyset::PolicySet;
pub use residual::{DetailedDecision, PartialResponseNew};
pub use schema::ActionCapability;
pub use schema::Schema;

use crate::k8s_authorizer::{SubjectAccessReviewCondition, SubjectAccessReviewConditionEffect};
use cedar_policy_core::ast;
use serde::{Deserialize, Serialize};

/// Condition type for Cedar policies
pub const CEDAR_CONDITION_TYPE: &str = "cedarpolicy.com/authorization-cedar";

/// Convert a policy set to a conditions chain without converting to CEL expressions.
/// Returns serialized Cedar policies as conditions.
pub fn residual_policy_set_to_conditions_chain(
    policy_set: &super::kube_invariants::PolicySet,
) -> Option<Vec<SubjectAccessReviewCondition>> {
    if policy_set.is_empty() {
        return None;
    }
    // Convert each policy to a SubjectAccessReviewCondition
    let conditions: Vec<SubjectAccessReviewCondition> = policy_set
        .as_ref()
        .policies()
        .map(|policy| {
            // Serialize the entire policy as a Cedar policy string
            let policy_string = policy.to_string();

            // Map Cedar effect to Kubernetes condition effect
            let effect = match policy.effect() {
                ast::Effect::Permit => SubjectAccessReviewConditionEffect::Allow,
                ast::Effect::Forbid => SubjectAccessReviewConditionEffect::DenyRequest,
            };

            SubjectAccessReviewCondition {
                id: policy.id().to_string(),
                effect,
                r#type: CEDAR_CONDITION_TYPE.to_string(),
                condition: policy_string,
                description: None,
            }
        })
        .collect();
    Some(conditions)
}

/// Convert a SubjectAccessReviewConditionSet containing Cedar policy conditions
/// back into a PolicySet that can be evaluated.
///
/// This function filters conditions by type `cedarpolicy.com/authorization-cedar`,
/// parses each condition's policy string, and combines them into a single PolicySet.
///
/// # Arguments
/// * `condition_set` - The condition set containing Cedar policy conditions
/// * `schema` - The Cedar schema needed for policy parsing and validation
///
/// # Returns
/// A `Result` containing the parsed `PolicySet`, or an error if parsing fails.
pub fn conditions_chain_to_policy_set(
    condition_set: &crate::k8s_authorizer::SubjectAccessReviewConditionSet,
    schema: std::sync::Arc<super::kube_invariants::Schema>,
) -> Result<super::kube_invariants::PolicySet, anyhow::Error> {
    // Filter conditions by type and extract Cedar policy strings
    let cedar_conditions: Vec<&SubjectAccessReviewCondition> = condition_set
        .conditions
        .as_ref()
        .map(|conditions| {
            conditions
                .iter()
                .filter(|c| c.r#type == CEDAR_CONDITION_TYPE)
                .collect()
        })
        .unwrap_or_default();

    if cedar_conditions.is_empty() {
        // Return an empty PolicySet
        return PolicySet::new(&ast::PolicySet::new(), schema)
            .map_err(|e| anyhow::anyhow!("Failed to create empty PolicySet: {}", e));
    }

    // Combine all policy strings with newlines and parse as a single PolicySet
    let combined_policy_string = cedar_conditions
        .iter()
        .map(|c| c.condition.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    PolicySet::from_str(&combined_policy_string, schema)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthorizationConditions(pub Vec<AuthorizationCELCondition>);

pub const CONDITIONAL_AUTHORIZATION_CONDITIONS_ANNOTATION: &str =
    "kubernetes.io/SubjectAccessReviewConditions";

impl AuthorizationConditions {
    pub fn from_policy_set<M: super::cel::EntityToCelVariableMapper>(
        policy_set: &super::kube_invariants::PolicySet,
        entity_uid_mapper: &mut M,
    ) -> Result<Self, super::cel::CedarToCelError> {
        let cel_conditions = policy_set
            .as_ref()
            .policies()
            .map(|p| AuthorizationCELCondition::new_from_policy(p, entity_uid_mapper))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(cel_conditions))
    }

    pub fn to_conditions_chain(&self) -> Vec<SubjectAccessReviewCondition> {
        self.0
            .iter()
            .map(|c| SubjectAccessReviewCondition {
                id: c.id.to_string(),
                effect: match c.effect {
                    AuthorizationCELConditionEffect::Allow => {
                        SubjectAccessReviewConditionEffect::Allow
                    }
                    AuthorizationCELConditionEffect::Deny => {
                        SubjectAccessReviewConditionEffect::DenyRequest
                    }
                },
                r#type: "k8s.io/authorization-cel".to_string(),
                condition: c.condition.to_string(),
                description: None,
            })
            .collect()
    }

    pub fn map_cel_exprs<F: Fn(&super::cel::CELExpression) -> super::cel::CELExpression>(
        &self,
        f: F,
    ) -> Self {
        Self(self.0.iter().map(|c| c.map_cel_expr(&f)).collect())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCELCondition {
    pub id: ast::PolicyID,
    pub condition: super::cel::CELExpression,
    pub effect: AuthorizationCELConditionEffect,
}

impl AuthorizationCELCondition {
    pub fn new(
        id: ast::PolicyID,
        condition: super::cel::CELExpression,
        effect: ast::Effect,
    ) -> Self {
        Self {
            id,
            condition,
            effect: match effect {
                ast::Effect::Permit => AuthorizationCELConditionEffect::Allow,
                ast::Effect::Forbid => AuthorizationCELConditionEffect::Deny,
            },
        }
    }
    pub fn new_from_policy<M: super::cel::EntityToCelVariableMapper>(
        policy: &ast::Policy,
        entity_uid_mapper: &mut M,
    ) -> Result<Self, super::cel::CedarToCelError> {
        Ok(Self::new(
            policy.id().clone(),
            super::cel::cedar_to_cel(&policy.condition(), entity_uid_mapper)?,
            policy.effect(),
        ))
    }
    pub fn map_cel_expr<F: Fn(&super::cel::CELExpression) -> super::cel::CELExpression>(
        &self,
        f: F,
    ) -> Self {
        Self {
            id: self.id.clone(),
            condition: f(&self.condition),
            effect: self.effect.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthorizationCELConditionEffect {
    Allow,
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s_authorizer::SubjectAccessReviewConditionEffect;
    use cedar_policy_core::extensions::Extensions;
    use cedar_policy_core::validator::json_schema::Fragment;
    use std::sync::Arc;

    #[test]
    fn test_conditions_chain_to_policy_set() {
        // Load schema from test files
        let (schema, _) = Fragment::from_cedarschema_str(
            include_str!("testfiles/simple.cedarschema"),
            Extensions::all_available(),
        )
        .unwrap();
        let schema = Schema::new(schema).unwrap();
        let schema = Arc::new(schema);

        // Test 1: Convert conditions with Cedar policies
        let condition_set = crate::k8s_authorizer::SubjectAccessReviewConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: Some(vec![
                SubjectAccessReviewCondition {
                    id: "test-policy-1".to_string(),
                    effect: SubjectAccessReviewConditionEffect::Allow,
                    r#type: CEDAR_CONDITION_TYPE.to_string(),
                    condition: r#"@id("test-policy-1")
permit(
    principal is k8s::User,
    action,
    resource
) when { principal.username == "testuser" };"#
                        .to_string(),
                    description: None,
                },
                SubjectAccessReviewCondition {
                    id: "test-policy-2".to_string(),
                    effect: SubjectAccessReviewConditionEffect::DenyRequest,
                    r#type: CEDAR_CONDITION_TYPE.to_string(),
                    condition: r#"@id("test-policy-2")
forbid(
    principal,
    action,
    resource
) when { resource.name == "forbidden" };"#
                        .to_string(),
                    description: None,
                },
            ]),
        };

        let policy_set = conditions_chain_to_policy_set(&condition_set, schema.clone()).unwrap();
        assert!(!policy_set.is_empty());
        assert_eq!(policy_set.as_ref().policies().count(), 2);

        // Verify we have both permit and forbid policies
        let policies: Vec<_> = policy_set.as_ref().policies().collect();
        let effects: Vec<_> = policies.iter().map(|p| p.effect()).collect();
        assert!(effects.contains(&ast::Effect::Permit));
        assert!(effects.contains(&ast::Effect::Forbid));

        // Test 2: Filter out non-Cedar conditions
        let condition_set = crate::k8s_authorizer::SubjectAccessReviewConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: Some(vec![
                SubjectAccessReviewCondition {
                    id: "cedar-policy".to_string(),
                    effect: SubjectAccessReviewConditionEffect::Allow,
                    r#type: CEDAR_CONDITION_TYPE.to_string(),
                    condition: r#"@id("cedar-policy")
permit(
    principal is k8s::User,
    action,
    resource
) when { principal.username == "testuser" };"#
                        .to_string(),
                    description: None,
                },
                SubjectAccessReviewCondition {
                    id: "cel-policy".to_string(),
                    effect: SubjectAccessReviewConditionEffect::Allow,
                    r#type: "k8s.io/authorization-cel".to_string(),
                    condition: "request.user.username == 'testuser'".to_string(),
                    description: None,
                },
            ]),
        };

        let policy_set = conditions_chain_to_policy_set(&condition_set, schema.clone()).unwrap();
        assert!(!policy_set.is_empty());
        // Should only have the Cedar policy, not the CEL one
        assert_eq!(policy_set.as_ref().policies().count(), 1);
        // Verify it's a permit policy (the Cedar one)
        let policy = policy_set.as_ref().policies().next().unwrap();
        assert_eq!(policy.effect(), ast::Effect::Permit);

        // Test 3: Empty conditions
        let condition_set = crate::k8s_authorizer::SubjectAccessReviewConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: None,
        };

        let policy_set = conditions_chain_to_policy_set(&condition_set, schema.clone()).unwrap();
        assert!(policy_set.is_empty());

        // Test 4: Conditions with no Cedar policies
        let condition_set = crate::k8s_authorizer::SubjectAccessReviewConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: Some(vec![SubjectAccessReviewCondition {
                id: "cel-only".to_string(),
                effect: SubjectAccessReviewConditionEffect::Allow,
                r#type: "k8s.io/authorization-cel".to_string(),
                condition: "request.user.username == 'testuser'".to_string(),
                description: None,
            }]),
        };

        let policy_set = conditions_chain_to_policy_set(&condition_set, schema.clone()).unwrap();
        assert!(policy_set.is_empty());

        // Test 5: Invalid Cedar policy should return error
        let condition_set = crate::k8s_authorizer::SubjectAccessReviewConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: Some(vec![SubjectAccessReviewCondition {
                id: "invalid-policy".to_string(),
                effect: SubjectAccessReviewConditionEffect::Allow,
                r#type: CEDAR_CONDITION_TYPE.to_string(),
                condition: "this is not a valid Cedar policy".to_string(),
                description: None,
            }]),
        };

        let result = conditions_chain_to_policy_set(&condition_set, schema.clone());
        assert!(result.is_err());
    }
}
