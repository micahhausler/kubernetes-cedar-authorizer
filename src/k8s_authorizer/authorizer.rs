use std::collections::HashMap;
use std::fmt::Display;

use crate::k8s_authorizer::{
    NonResourceAttributes, RequestType, StarWildcardStringSelector, SubjectAccessReview,
};

use super::err::ParseError;
use crate::cedar_authorizer::kube_invariants;

use super::attributes::{AcrAttributes, SarAttributes, ResourceAttributes, UserInfo, Verb};
use super::err::AuthorizerError;
use super::selectors::Selector;
use cedar_policy_core::ast::{self, EntityUID};

/// AuthorizationContext abstracts the information needed to perform authorization.
/// Different request types (SAR, ACR) implement this trait with different entity construction strategies.
pub trait AuthorizationContext {
    /// Returns the user information for authorization.
    fn user(&self) -> &UserInfo;

    /// Returns the verb/action being requested.
    fn verb(&self) -> &Verb;

    /// Returns the request type (Resource or NonResource).
    fn request_type(&self) -> &RequestType;

    /// Indicates whether this context supports conditional authorization.
    /// SAR supports conditional auth (with unknown entities), ACR does not (all entities known).
    fn supports_conditional(&self) -> bool;
}

pub trait KubernetesAuthorizer: Sync {
    /// Determines whether the request is authorized.
    /// Returns a Response object with the decision, reason, and errors, or an unexpected error.
    fn is_authorized<C: AuthorizationContext + Send + Sync>(
        &self,
        ctx: C,
    ) -> impl std::future::Future<Output = Result<Response, AuthorizerError>> + Send;

    /// Convenience method that converts the Result<Response, AuthorizerError> into a Response.
    /// If the Result is an unexpected error, NoOpinion is returned, and the errors are added to the Response.
    /// If the Result is ok, the Response is returned as is.
    fn is_authorized_response<C: AuthorizationContext + Send + Sync>(
        &self,
        ctx: C,
    ) -> impl std::future::Future<Output = Response> + Send {
        async move { self.is_authorized(ctx).await.into() }
    }
}

#[derive(Debug)]
pub struct Response {
    pub decision: Decision,
    pub reason: Reason,
    pub errors: Vec<AuthorizerError>,
}

#[derive(Debug, PartialEq, Default)]
pub struct Reason(Option<String>);

impl Reason {
    pub fn unexpected_error() -> Self {
        "Got unexpected error".to_string().into()
    }
    pub fn allowed_by_policies(action: &str, policy_ids: &Vec<ast::PolicyID>) -> Self {
        format!("action {action} allowed by policies {policy_ids:?}").into()
    }
    pub fn denied_by_policies(action: &str, policy_ids: &Vec<ast::PolicyID>) -> Self {
        format!("action {action} denied by policies {policy_ids:?}").into()
    }
    pub fn no_allow_policy_match(action: &str) -> Self {
        format!("no allow policy matched action {action}").into()
    }
    pub fn not_unconditionally_allowed(
        action: &str,
        conditions: &kube_invariants::PolicySet,
    ) -> Self {
        format!("action {action} is not unconditionally allowed. conditions: '{conditions}'").into()
    }
    pub fn with_cause(self, cause: Reason) -> Self {
        match (&self.0, &cause.0) {
            (Some(reason), Some(cause)) => format!("{reason}: {cause}").into(),
            (None, _) => cause,
            (_, None) => self,
        }
    }
}

impl From<String> for Reason {
    fn from(value: String) -> Self {
        Self(Some(value))
    }
}

impl Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.as_ref().unwrap_or(&"".to_string()))
    }
}

impl From<Result<Response, AuthorizerError>> for Response {
    fn from(value: Result<Response, AuthorizerError>) -> Self {
        match value {
            Ok(r) => r,
            Err(e) => Response {
                decision: Decision::NoOpinion,
                reason: Reason::unexpected_error(),
                errors: vec![e],
            },
        }
    }
}

impl Response {
    pub fn no_opinion() -> Self {
        Response {
            decision: Decision::NoOpinion,
            reason: Default::default(),
            errors: Default::default(),
        }
    }
    pub fn allow() -> Self {
        Response {
            decision: Decision::Allow,
            reason: Default::default(),
            errors: Default::default(),
        }
    }
    pub fn with_reason(self, reason: Reason) -> Self {
        Self {
            decision: self.decision,
            reason,
            errors: self.errors,
        }
    }
    pub fn with_errors(self, errors: impl IntoIterator<Item = AuthorizerError>) -> Self {
        Self {
            decision: self.decision,
            reason: self.reason,
            errors: errors.into_iter().collect(),
        }
    }
    pub fn conditional(
        policies: kube_invariants::PolicySet,
        unknown_jsonpaths_to_uid: HashMap<String, EntityUID>,
    ) -> Self {
        Self {
            decision: Decision::Conditional(policies, unknown_jsonpaths_to_uid),
            reason: Default::default(),
            errors: Default::default(),
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    Allow,
    Conditional(kube_invariants::PolicySet, HashMap<String, EntityUID>),
    Deny,
    NoOpinion,
}

impl Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Decision::Allow => write!(f, "Decision::Allow"),
            Decision::Conditional(policies, unknown_jsonpaths_to_uid) => write!(
                f,
                r#"Decision::Conditional: {policies} ({unknown_jsonpaths_to_uid:?})"#
            ),
            Decision::Deny => write!(f, "Decision::Deny"),
            Decision::NoOpinion => write!(f, "Decision::NoOpinion"),
        }
    }
}

impl AuthorizationContext for SarAttributes {
    fn user(&self) -> &UserInfo {
        &self.user
    }

    fn verb(&self) -> &Verb {
        &self.verb
    }

    fn request_type(&self) -> &RequestType {
        &self.request_type
    }

    fn supports_conditional(&self) -> bool {
        true
    }
}

impl AuthorizationContext for AcrAttributes {
    fn user(&self) -> &UserInfo {
        &self.user
    }

    fn verb(&self) -> &Verb {
        &self.verb
    }

    fn request_type(&self) -> &RequestType {
        &self.request_type
    }

    fn supports_conditional(&self) -> bool {
        false
    }
}

impl SarAttributes {
    pub fn from_subject_access_review(value: &SubjectAccessReview) -> Result<Self, ParseError> {
        Self::try_from(value.clone())
    }
}

// TODO: Implement proper AcrAttributes::from_authorization_conditions_request when implementing full ACR support

impl TryFrom<SubjectAccessReview> for SarAttributes {
    type Error = ParseError;
    fn try_from(value: SubjectAccessReview) -> Result<Self, Self::Error> {
        let spec = value.spec;
        let user = UserInfo {
            name: spec.user.ok_or_else(|| {
                ParseError::InvalidUsername("".to_string(), "cannot be empty".to_string())
            })?,
            uid: spec.uid,
            groups: spec.groups.unwrap_or_default().into_iter().collect(),
            extra: spec.extra.unwrap_or_default().into_iter().collect(),
        };
        match (spec.resource_attributes, spec.non_resource_attributes) {
            (Some(resource_attrs), None) => {
                let verb: Verb = resource_attrs.verb.unwrap_or_default().parse()?;

                Ok(SarAttributes {
                    user,
                    verb: verb.clone(),
                    request_type: RequestType::Resource(ResourceAttributes {
                        namespace: resource_attrs.namespace.unwrap_or_default().parse()?,
                        resource: resource_attrs.resource.unwrap_or_default().parse()?,
                        name: resource_attrs.name.unwrap_or_default().parse()?,
                        api_group: resource_attrs.group.unwrap_or_default().parse()?,
                        api_version: match resource_attrs.version.unwrap_or_default().parse()? {
                            StarWildcardStringSelector::Exact(s) => match s.as_str() {
                                "" => StarWildcardStringSelector::Any, // Fold apiVersion="" into apiVersion="*"
                                _ => StarWildcardStringSelector::Exact(s),
                            },
                            StarWildcardStringSelector::Any => StarWildcardStringSelector::Any,
                        },
                        field_selector: match resource_attrs.field_selector {
                            Some(selector_params) => {
                                match (selector_params.raw_selector, selector_params.requirements) {
                                    (Some(_), _) => {
                                        return Err(ParseError::InvalidFieldSelectorRequirement(
                                            "raw_selector is not supported".to_string(),
                                        ))
                                    }
                                    (None, Some(reqs)) => Some(
                                        reqs.into_iter()
                                            .map(|req| req.try_into())
                                            .collect::<Result<Vec<Selector>, ParseError>>()?,
                                    ),
                                    (None, None) => None,
                                }
                            }
                            None => None,
                        },
                        label_selector: match resource_attrs.label_selector {
                            Some(selector_params) => {
                                match (selector_params.raw_selector, selector_params.requirements) {
                                    (Some(_), _) => {
                                        return Err(ParseError::InvalidLabelSelectorRequirement(
                                            "raw_selector is not supported".to_string(),
                                        ))
                                    }
                                    (None, Some(reqs)) => Some(
                                        reqs.into_iter()
                                            .map(|req| req.try_into())
                                            .collect::<Result<Vec<Selector>, ParseError>>()?,
                                    ),
                                    (None, None) => None,
                                }
                            }
                            None => None,
                        },
                    }),
                })
            }
            (None, Some(nonresource_attrs)) => Ok(SarAttributes {
                user,
                verb: nonresource_attrs.verb.unwrap_or_default().parse()?,
                request_type: RequestType::NonResource(NonResourceAttributes {
                    // If the path is not specified, we assume it means "any path".
                    path: nonresource_attrs
                        .path
                        .map(|p| p.parse())
                        .transpose()?
                        .unwrap_or(StarWildcardStringSelector::Any),
                }),
            }),
            (Some(_), Some(_)) => Err(ParseError::InvalidSubjectAccessReview(
                "resource and non-resource attributes are mutually exclusive".to_string(),
            )),
            (None, None) => Err(ParseError::InvalidSubjectAccessReview(
                "no resource or non-resource attributes".to_string(),
            )),
        }
    }
}
