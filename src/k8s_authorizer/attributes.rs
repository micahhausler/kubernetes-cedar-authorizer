use super::err::ParseError;
use super::extended_sar::SubjectAccessReviewConditionSet;
use super::selectors::Selector;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::str::FromStr;

// TODO: Encode as Attributes<T> where T is the type of the attributes, and then use a trait to implement the methods for the different types?
pub struct SarAttributes {
    // user returns the user.Info object to authorize
    // if impersonation has taken place, this represents the impersonated user
    pub user: UserInfo,

    // verb returns the kube verb associated with API requests (this includes get, list, watch, create, update, patch, delete, deletecollection, and proxy),
    // or the lowercased HTTP verb associated with non-API requests (this includes get, put, post, patch, and delete)
    // "*" means all.
    pub verb: Verb,

    pub request_type: RequestType,
}

#[derive(Clone)]
pub enum RequestType {
    Resource(ResourceAttributes),
    NonResource(NonResourceAttributes),
}

#[derive(Clone)]
pub struct NonResourceAttributes {
    pub path: StarWildcardStringSelector,
}

// TODO: Add the "post", "put", etc. nonresource verbs
// Should these be split between resource and non-resource verbs?
#[derive(Clone, PartialEq)]
pub enum Verb {
    Any,
    Get,
    List,
    Watch,
    Create,
    Update,
    Patch,
    Delete,
    DeleteCollection,
    Connect,
    Impersonate,
    ConstrainedImpersonate,
    Custom(String),
}

impl Display for Verb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Verb::Any => "*",
            Verb::Get => "get",
            Verb::List => "list",
            Verb::Watch => "watch",
            Verb::Create => "create",
            Verb::Update => "update",
            Verb::Patch => "patch",
            Verb::Delete => "delete",
            Verb::DeleteCollection => "deletecollection",
            Verb::Connect => "connect",
            Verb::Impersonate => "impersonate",
            Verb::ConstrainedImpersonate => "constrainedimpersonate",
            Verb::Custom(v) => v,
        })
    }
}

fn str_is_lowercase_ascii(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_lowercase())
}

impl FromStr for Verb {
    type Err = ParseError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        if s.len() > 64 {
            return Err(ParseError::InvalidVerb(
                s.to_string(),
                "must be at most 64 characters".to_string(),
            ));
        }
        if s == "*" {
            return Ok(Verb::Any);
        }
        if !str_is_lowercase_ascii(s) {
            return Err(ParseError::InvalidVerb(
                s.to_string(),
                "must only consist of ASCII lowercase letters".to_string(),
            ));
        }
        Ok(match s {
            "get" => Verb::Get,
            "list" => Verb::List,
            "watch" => Verb::Watch,
            "create" => Verb::Create,
            "update" => Verb::Update,
            "patch" => Verb::Patch,
            "delete" => Verb::Delete,
            "deletecollection" => Verb::DeleteCollection,
            "connect" => Verb::Connect,
            "impersonate" => Verb::Impersonate,
            "constrainedimpersonate" => Verb::ConstrainedImpersonate,
            _ => Verb::Custom(s.to_ascii_lowercase()),
        })
    }
}

impl Verb {
    // When is_read_only == true, the request has no side effects, other than
    // caching, logging, and other incidentals.
    /*pub fn is_read_only(&self) -> bool {
        // As per Kubernetes upstream impl.
        matches!(self, Verb::Get | Verb::List | Verb::Watch)
    }*/
}

#[derive(PartialEq)]
pub enum OneOrAll<T> {
    // TODO: Rename to Any?
    All,
    One(T),
}

/// A value that when string-encoded is either "*" (matching anything) or a string (matching exactly).
#[derive(Clone, Debug)]
pub enum StarWildcardStringSelector {
    Any,
    Exact(String),
}

impl FromStr for StarWildcardStringSelector {
    type Err = ParseError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "*" => Ok(StarWildcardStringSelector::Any),
            // TODO: Require that the string is lowercase ascii, does not have spaces, and is at most 255 characters, or something similar.
            _ => Ok(StarWildcardStringSelector::Exact(s.to_string())),
        }
    }
}
impl Display for StarWildcardStringSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Exact(s) => f.write_str(s),
        }
    }
}

impl StarWildcardStringSelector {
    pub fn is_exact(&self) -> bool {
        matches!(self, StarWildcardStringSelector::Exact(_))
    }
}

/// A value that when string-encoded is either "" (matching anything) or a string (matching exactly).
#[derive(Clone, Debug)]
pub enum EmptyWildcardStringSelector {
    Any,
    Exact(String),
}

impl FromStr for EmptyWildcardStringSelector {
    type Err = ParseError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "" => Ok(Self::Any),
            // TODO: Fold "*" literal into Any, even though it's not technically valid by k8s, or throw an error or warning?
            // TODO: Require that the string is lowercase ascii, does not have spaces, and is at most 255 characters, or something similar.
            _ => Ok(Self::Exact(s.to_string())),
        }
    }
}
impl Display for EmptyWildcardStringSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str(""),
            Self::Exact(s) => f.write_str(s),
        }
    }
}

#[derive(Clone, Debug)]
pub enum CombinedResource {
    Any,

    AnyResourceSpecificSubresource {
        subresource: String,
    },

    // TODO: Kubernetes RBAC didn't implement this one, should we allow it?
    // What happens for a SAR that is like this? I guess it is matched only
    // for a rule that was *. Don't enable for now
    // SpecificResourceAnySubresource { resource: String },
    ResourceOnly {
        resource: String,
    },

    ResourceSubresource {
        resource: String,
        subresource: String,
    },
}

impl CombinedResource {
    fn new(resource: &str, subresource: &str) -> Result<Self, ParseError> {
        if !(str_is_lowercase_ascii(resource) || resource == "*") {
            return Err(ParseError::InvalidResource(
                resource.to_string(),
                "must be lowercase ascii".to_string(),
            ));
        }
        if !(str_is_lowercase_ascii(subresource)) {
            return Err(ParseError::InvalidSubresource(
                subresource.to_string(),
                "must be lowercase ascii".to_string(),
            ));
        }

        let resource = resource.to_string();
        let subresource = subresource.to_string();

        match (resource.as_str(), subresource.as_str()) {
            ("", _) => Err(ParseError::InvalidResource(
                resource.to_string(),
                "cannot be empty".to_string(),
            )),

            ("*", "") => Ok(CombinedResource::Any),
            ("*", _) => Ok(CombinedResource::AnyResourceSpecificSubresource { subresource }),

            (_, "") => Ok(CombinedResource::ResourceOnly { resource }),
            (_, _) => Ok(CombinedResource::ResourceSubresource {
                resource,
                subresource,
            }),
        }
    }

    pub fn wildcard(&self) -> bool {
        match self {
            CombinedResource::Any => true,
            CombinedResource::AnyResourceSpecificSubresource { .. } => true,
            //CombinedResource::SpecificResourceAnySubresource { .. } => true,
            _ => false,
        }
    }

    pub fn concrete(&self) -> bool {
        matches!(
            self,
            CombinedResource::ResourceOnly { .. } | CombinedResource::ResourceSubresource { .. }
        )
    }
}

impl FromStr for CombinedResource {
    type Err = ParseError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let mut parts = s.splitn(2, '/');
        CombinedResource::new(
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        )
    }
}

impl Display for CombinedResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CombinedResource::Any => f.write_str("*"),
            CombinedResource::AnyResourceSpecificSubresource { subresource } => {
                write!(f, "*/{subresource}")
            }
            //CombinedResource::SpecificResourceAnySubresource { resource } => write!(f, "{resource}/*"),
            CombinedResource::ResourceOnly { resource } => f.write_str(resource),
            CombinedResource::ResourceSubresource {
                resource,
                subresource,
            } => write!(f, "{resource}/{subresource}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResourceAttributes {
    // The namespace of the object, if a request is for a REST object.
    // Currently, there is no distinction between no namespace and all namespaces
    // "" (empty) is empty for cluster-scoped resources
    // "" (empty) means "all" for namespace scoped resources from a SubjectAccessReview or SelfSubjectAccessReview
    // TODO: Actually use a multi-state enum here, which can be Any, In(Vec<String>), or NotIn(Vec<String>)
    // TODO: Would it be possible (or even make sense) for SAR senders to distinguish between "unset" and "any" namespace?
    pub namespace: EmptyWildcardStringSelector,

    pub resource: CombinedResource,

    // name returns the name of the object as parsed off the request.  This will not be present for all request types, but
    // will be present for: get, update, delete
    // "" (empty) means all.
    // TODO: Actually use a multi-state enum here, which can be Any, In(Vec<String>), or NotIn(Vec<String>)
    pub name: EmptyWildcardStringSelector,

    // The group of the resource, if a request is for a REST object.
    // "*" means all.
    pub api_group: StarWildcardStringSelector,

    // api_version returns the version of the group requested, if a request is for a REST object.
    // "*" means all.
    // TODO: We could use this to determine which API version is available, in case we do not want to type-check against
    // all versions of the resource, or only the storage one.
    pub api_version: StarWildcardStringSelector,

    // ParseFieldSelector is lazy, thread-safe, and stores the parsed result and error.
    // It returns an error if the field selector cannot be parsed.
    // The returned requirements must be treated as readonly and not modified.
    // TODO: Use field selectors to authorize impersonation requests in a fine-grained way with only one SAR
    // The username is either both or either encoded as the resource name, and .user.username In (lucas),
    // .user.groups In (admin, dev),
    // .user.uid In (1234567890)
    // .user.extra[example.org/foo] In (bar, baz), and
    // .request.verb In (get, list, watch, create, update, patch, delete, deletecollection, connect)
    // .request.resource In (pods, nodes, namespaces, secrets, configmaps, etc.)
    // .request.apiGroup    In (core, apps, etc.)
    // etc. To be consistent with VAP, maybe refer to the user as .request.user instead of top-level
    pub field_selector: Option<Vec<Selector>>,

    // ParseLabelSelector is lazy, thread-safe, and stores the parsed result and error.
    // It returns an error if the label selector cannot be parsed.
    // The returned requirements must be treated as readonly and not modified.
    pub label_selector: Option<Vec<Selector>>,
}

impl ResourceAttributes {
    pub fn is_typed_resource(&self) -> bool {
        matches!(
            (&self.api_group, &self.resource),
            (
                StarWildcardStringSelector::Exact(_),
                CombinedResource::ResourceOnly { .. }
                    | CombinedResource::ResourceSubresource { .. }
            )
        )
    }

    // TODO: Should we validate to only allow only field selectors for specific verbs?
    // TODO: The more generic solution here is to allow multiple values for a field selector,
    // get a residual, and use the SAT/SMT/symbolic compiler method to make sure that all possible values
    // are authorized.
    pub fn default_from_selectors(&mut self) -> Result<(), ParseError> {
        if let Some(field_selectors) = &self.field_selector {
            for field_selector in field_selectors {
                match field_selector.key.as_str() {
                    // Populate the name field from the field selector, if present, like Kubernetes does.
                    "metadata.name" => {
                        match (&self.name, field_selector.exact_match()) {
                            // Fold the field selector value into the spec requirement, just like Kubernetes RequestInfo code does.
                            (EmptyWildcardStringSelector::Any, Some(fieldselector_name)) => {
                                self.name = EmptyWildcardStringSelector::Exact(fieldselector_name);
                            }
                            // No requirements, nothing to do.
                            (EmptyWildcardStringSelector::Any, None) => (),
                            // If name is specified both in the SAR spec and in the field selector, they must match.
                            (
                                EmptyWildcardStringSelector::Exact(spec_name),
                                Some(fieldselector_name),
                            ) => {
                                if spec_name.as_str() != fieldselector_name {
                                    return Err(ParseError::InvalidFieldSelectorRequirement(format!("if metadata.name is specified both on the SubjectAccessReview spec ({spec_name}) and in the field selector ({fieldselector_name}), they must match")));
                                }
                            }
                            // This is the usual case, name is specified in the SAR spec, but no field selector is present.
                            (EmptyWildcardStringSelector::Exact(_), None) => (),
                        }
                    }
                    // Populate the namespace field from the field selector in the similar manner, however, UNLIKE Kubernetes.
                    // We here choose to be consistent with the way we populate the name field, and not Kubernetes.
                    "metadata.namespace" => {
                        match (&self.namespace, field_selector.exact_match()) {
                            // Fold the field selector value into the spec requirement.
                            (EmptyWildcardStringSelector::Any, Some(fieldselector_namespace)) => {
                                self.namespace =
                                    EmptyWildcardStringSelector::Exact(fieldselector_namespace);
                            }
                            // No requirements, nothing to do.
                            (EmptyWildcardStringSelector::Any, None) => (),
                            // If namespace is specified both in the SAR spec and in the field selector, they must match.
                            (
                                EmptyWildcardStringSelector::Exact(spec_namespace),
                                Some(fieldselector_namespace),
                            ) => {
                                if spec_namespace.as_str() != fieldselector_namespace {
                                    return Err(ParseError::InvalidFieldSelectorRequirement(format!("if metadata.namespace is specified both on the SubjectAccessReview spec ({spec_namespace}) and in the field selector ({fieldselector_namespace}), they must match")));
                                }
                            }
                            // This is the usual case, namespace is specified in the SAR spec, but no field selector is present.
                            (EmptyWildcardStringSelector::Exact(_), None) => (),
                        }
                    }
                    _ => (),
                }
            }
        }
        Ok(())
    }
}

pub struct UserInfo {
    // name returns the name that uniquely identifies this user among all
    // other active users.
    pub name: String,

    // uid returns a unique value for a particular user that will change
    // if the user is removed from the system and another user is added with
    // the same name.
    pub uid: Option<String>,

    // groups returns the names of the groups the user is a member of
    // TODO: Warning if duplicate groups are present?
    pub groups: HashSet<String>,

    // extra can contain any additional information that the authenticator
    // thought was interesting.  One example would be scopes on a token.
    // Keys in this map should be namespaced to the authenticator or
    // authenticator/authorizer pair making use of them.
    // For instance: "example.org/foo" instead of "foo"
    // This is a map[string][]string because it needs to be serializeable into
    // a SubjectAccessReviewSpec.authorization.k8s.io for proper authorization
    // delegation flows
    // In order to faithfully round-trip through an impersonation flow, these keys
    // MUST be lowercase.
    pub extra: BTreeMap<String, Vec<String>>,
}

impl UserInfo {
    // TODO: Also check for system:unauthenticated group?
    /*pub fn is_any_principal(&self) -> bool {
        Self::is_any_username(&self.name)
    }*/

    pub fn is_any_username(username: &str) -> bool {
        username == "system:anonymous"
    }
}

/// AuthorizationConditionsAttributes represents attributes for AuthorizationConditionsReview requests.
/// This is a stub implementation that will be fully implemented later.
pub struct AcrAttributes {
    pub user: UserInfo,
    pub verb: Verb,
    pub request_type: RequestType,
    // TODO: Add fields for accessing object/old_object JSON when implementing
    pub object: Option<serde_json::Value>,
    pub old_object: Option<serde_json::Value>,
    pub condition_set: SubjectAccessReviewConditionSet,
}

impl AcrAttributes {
    /// Creates a new AcrAttributes instance from an AuthorizationConditionsRequest.
    /// AuthorizationConditionsReview requests are always resource requests (never non-resource).
    pub fn new(request: super::authorization_conditions_review::AuthorizationConditionsRequest) -> Result<Self, ParseError> {
        // Extract user info
        let user_info = &request.user_info;
        let user = UserInfo {
            name: user_info
                .username
                .as_ref()
                .ok_or_else(|| {
                    ParseError::InvalidUsername("".to_string(), "cannot be empty".to_string())
                })?
                .clone(),
            uid: user_info.uid.clone(),
            groups: user_info
                .groups
                .as_ref()
                .map(|g| g.iter().cloned().collect())
                .unwrap_or_default(),
            extra: user_info
                .extra
                .as_ref()
                .map(|e| {
                    e.iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        };

        // Extract verb from authorization_verb
        let verb: Verb = request.authorization_verb.parse()?;

        // Build resource attributes
        // AuthorizationConditionsRequest is always a resource request (not non-resource)
        let resource = {
            // Combine resource and subresource
            let resource_str = request.resource.resource.clone();
            let subresource_str = request.sub_resource.as_ref().map(|s| s.as_str()).unwrap_or("");
            if subresource_str.is_empty() {
                resource_str.parse()?
            } else {
                format!("{}/{}", resource_str, subresource_str).parse()?
            }
        };

        let namespace = request
            .namespace
            .as_ref()
            .map(|n| n.parse())
            .transpose()?
            .unwrap_or_else(|| "".parse().unwrap());

        let name = request
            .name
            .as_ref()
            .map(|n| n.parse())
            .transpose()?
            .unwrap_or_else(|| "".parse().unwrap());

        let api_group = request.resource.group.parse()?;

        let api_version = {
            let version = request.resource.version.parse()?;
            match version {
                StarWildcardStringSelector::Exact(s) => match s.as_str() {
                    "" => StarWildcardStringSelector::Any, // Fold empty into Any
                    _ => StarWildcardStringSelector::Exact(s),
                },
                StarWildcardStringSelector::Any => StarWildcardStringSelector::Any,
            }
        };

        Ok(Self {
            user,
            verb,
            request_type: RequestType::Resource(ResourceAttributes {
                namespace,
                resource,
                name,
                api_group,
                api_version,
                field_selector: None, // AuthorizationConditionsRequest doesn't have field selectors
                label_selector: None, // AuthorizationConditionsRequest doesn't have label selectors
            }),
            object: request.object,
            old_object: request.old_object,
            condition_set: request.condition_set,
        })
    }

    pub fn build_principal_entity(&self) -> Result<cedar_policy_core::entities::Entity, super::err::AuthorizerError> {
        use crate::cedar_authorizer::{EntityBuilder, BuiltEntity, RecordBuilder};
        use crate::schema::core::{PRINCIPAL_NODE, PRINCIPAL_SERVICEACCOUNT, PRINCIPAL_UNAUTHENTICATEDUSER, PRINCIPAL_USER};
        use cedar_policy_core::ast::EntityUID;
        use cedar_policy_core::tpe::entities::PartialEntity;
        use smol_str::ToSmolStr;
        use std::collections::HashSet;

        if super::UserInfo::is_any_username(&self.user.name) {
            EntityBuilder::new().build(PRINCIPAL_UNAUTHENTICATEDUSER.name.name())
        } else {
            let mut entity_builder: EntityBuilder = EntityBuilder::new()
                .with_attr("username", self.user.name.to_smolstr())
                .with_attr(
                    "groups",
                    self.user.groups
                        .iter()
                        .map(|s| s.to_smolstr())
                        .collect::<HashSet<_>>(),
                )
                .with_attr("uid", self.user.uid.as_ref())
                .with_attr("extra", self.user.extra.clone());

            let mut principal_type = PRINCIPAL_USER.name.name();

            if let Some(sa_nsname_str) = self.user.name.strip_prefix("system:serviceaccount:") {
                let parts: Vec<&str> = sa_nsname_str.split(':').collect();
                if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                    return Err(super::err::AuthorizerError::InvalidPrincipal(
                        self.user.name.clone(),
                        "expected format: 'system:serviceaccount:<namespace>:<name>'".to_string(),
                    ));
                }

                entity_builder.add_attr("serviceAccountNamespace", parts[0]);
                entity_builder.add_attr("serviceAccountName", parts[1]);
                principal_type = PRINCIPAL_SERVICEACCOUNT.name.name();
            } else if let Some(nodename) = self.user.name.strip_prefix("system:node:") {
                if nodename.is_empty() {
                    return Err(super::err::AuthorizerError::InvalidPrincipal(
                        self.user.name.clone(),
                        "expected format: 'system:node:<name>'".to_string(),
                    ));
                }
                principal_type = PRINCIPAL_NODE.name.name();
                entity_builder.add_attr("nodeName", nodename);
            }

            entity_builder.build(principal_type)
            
        };
    }

    /// Builds all Cedar entities from the AcrAttributes data.
    /// Returns fully-known entities (no partial/unknown values) suitable for direct evaluation.
    pub fn build_entities(
        &self,
        schema: &std::sync::Arc<crate::cedar_authorizer::kube_invariants::Schema>,
    ) -> Result<cedar_policy_core::tpe::entities::PartialEntities, super::err::AuthorizerError> {
        use crate::cedar_authorizer::{EntityBuilder, BuiltEntity, RecordBuilder};
        use crate::schema::core::{PRINCIPAL_NODE, PRINCIPAL_SERVICEACCOUNT, PRINCIPAL_UNAUTHENTICATEDUSER, PRINCIPAL_USER};
        use cedar_policy_core::ast::EntityUID;
        use cedar_policy_core::tpe::entities::PartialEntity;
        use smol_str::ToSmolStr;
        use std::collections::HashSet;

        // Build principal entity
        let principal_entity = if super::UserInfo::is_any_username(&self.user.name) {
            EntityBuilder::new().build(PRINCIPAL_UNAUTHENTICATEDUSER.name.name())
        } else {
            let mut entity_builder: EntityBuilder = EntityBuilder::new()
                .with_attr("username", self.user.name.to_smolstr())
                .with_attr(
                    "groups",
                    self.user.groups
                        .iter()
                        .map(|s| s.to_smolstr())
                        .collect::<HashSet<_>>(),
                )
                .with_attr("uid", self.user.uid.as_ref())
                .with_attr("extra", self.user.extra.clone());

            let mut principal_type = PRINCIPAL_USER.name.name();

            if let Some(sa_nsname_str) = self.user.name.strip_prefix("system:serviceaccount:") {
                let parts: Vec<&str> = sa_nsname_str.split(':').collect();
                if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                    return Err(super::err::AuthorizerError::InvalidPrincipal(
                        self.user.name.clone(),
                        "expected format: 'system:serviceaccount:<namespace>:<name>'".to_string(),
                    ));
                }

                entity_builder.add_attr("serviceAccountNamespace", parts[0]);
                entity_builder.add_attr("serviceAccountName", parts[1]);
                principal_type = PRINCIPAL_SERVICEACCOUNT.name.name();
            } else if let Some(nodename) = self.user.name.strip_prefix("system:node:") {
                if nodename.is_empty() {
                    return Err(super::err::AuthorizerError::InvalidPrincipal(
                        self.user.name.clone(),
                        "expected format: 'system:node:<name>'".to_string(),
                    ));
                }
                principal_type = PRINCIPAL_NODE.name.name();
                entity_builder.add_attr("nodeName", nodename);
            }

            entity_builder.build(principal_type)
        };
        let principal_entity_uid = principal_entity.uid().clone();

        // Build action entity
        let action_str = self.verb.to_string();
        let action_entity_uid: EntityUID = match &self.request_type {
            super::RequestType::Resource(_) => {
                format!(r#"k8s::Action::"{action_str}""#).parse()?
            }
            super::RequestType::NonResource(_) => {
                format!(r#"k8s::nonresource::Action::"{action_str}""#).parse()?
            }
        };

        // Build action entity - for now, ancestors can be None since they're optional
        // TODO: Figure out how to get action ancestors from CoreSchema if needed
        let action_entity = PartialEntity {
            uid: action_entity_uid.clone(),
            attrs: None,
            ancestors: None, // Action ancestors are optional and can be populated later if needed
            tags: None,
        };

        // Build resource entity
        let resource_entity = self.build_resource_entity(schema)?;
        let resource_entity_uid = resource_entity.uid().clone();

        // Combine all entities
        let (principal_entities, _) = principal_entity.into_parts("principal");
        let (resource_entities, _) = resource_entity.into_parts("resource");

        let entities = cedar_policy_core::tpe::entities::PartialEntities::from_entities(
            principal_entities
                .into_iter()
                .chain(resource_entities.into_iter())
                .chain(std::iter::once((action_entity_uid.clone(), action_entity))),
            schema.as_ref().as_ref(),
        )?;

        Ok(entities)
    }

    /// Builds the resource entity with full JSON objects converted to entities.
    fn build_resource_entity(
        &self,
        schema: &std::sync::Arc<crate::cedar_authorizer::kube_invariants::Schema>,
    ) -> Result<crate::cedar_authorizer::BuiltEntity, super::err::AuthorizerError> {
        use crate::cedar_authorizer::{EntityBuilder, RecordBuilder};
        use cedar_policy_core::ast::Name;
        use kube::core::GroupVersion;
        use smol_str::ToSmolStr;

        let resource_attrs = match &self.request_type {
            super::RequestType::Resource(attrs) => attrs,
            super::RequestType::NonResource(_) => {
                return Err(super::err::AuthorizerError::UnexpectedSchemaShape(
                    "AuthorizationConditionsReview is always a resource request".to_string(),
                ));
            }
        };

        // Find the resource entity type in the schema
        let (api_group, resource_name) = match (&resource_attrs.api_group, &resource_attrs.resource) {
            (
                super::StarWildcardStringSelector::Exact(api_group),
                super::CombinedResource::ResourceOnly { resource },
            )
            | (
                super::StarWildcardStringSelector::Exact(api_group),
                super::CombinedResource::ResourceSubresource { resource, .. },
            ) => (api_group.as_str(), resource.as_str()),
            _ => {
                return Err(super::err::AuthorizerError::UnexpectedSchemaShape(
                    "ACR requires exact apiGroup and resource (no wildcards)".to_string(),
                ));
            }
        };

        // Look up entity type in schema
        let (resource_type_namespace_name, resource_type_namespace, typed_resource_entity_id, resource_type) =
            self.find_schema_entity_for_api_group_and_resource(schema, api_group, resource_name)
                .ok_or_else(|| {
                    super::err::AuthorizerError::UnexpectedSchemaShape(format!(
                        "Resource type {}/{} not found in schema",
                        api_group, resource_name
                    ))
                })?;

        // Get the record type for the resource entity
        let record = self.entity_to_record(resource_type)?;

        // Start building the resource entity
        let mut resource_builder = EntityBuilder::new()
            .with_attr("apiGroup", api_group.to_smolstr())
            .with_attr("resourceCombined", resource_attrs.resource.to_string().to_smolstr())
            .with_attr(
                "name",
                match &resource_attrs.name {
                    super::EmptyWildcardStringSelector::Any => {
                        return Err(super::err::AuthorizerError::UnexpectedSchemaShape(
                            "ACR requires exact resource name (no wildcards)".to_string(),
                        ));
                    }
                    super::EmptyWildcardStringSelector::Exact(name) => name.to_string().to_smolstr(),
                },
            );

        // Add namespace if present
        if record.attributes.contains_key("namespace") {
            match &resource_attrs.namespace {
                super::EmptyWildcardStringSelector::Any => {
                    return Err(super::err::AuthorizerError::UnexpectedSchemaShape(
                        "ACR requires exact namespace (no wildcards)".to_string(),
                    ));
                }
                super::EmptyWildcardStringSelector::Exact(ns_name) => {
                    resource_builder.add_attr("namespace", ns_name.to_smolstr());
                }
            }
        }

        // Get API version - must be exact for ACR
        let api_version = match &resource_attrs.api_version {
            super::StarWildcardStringSelector::Exact(version) => version.as_str(),
            super::StarWildcardStringSelector::Any => {
                return Err(super::err::AuthorizerError::UnexpectedSchemaShape(
                    "ACR requires exact apiVersion (no wildcards)".to_string(),
                ));
            }
        };

        let _api_group_version: smol_str::SmolStr =
            GroupVersion::gv(api_group, api_version).api_version().into();

        // Build request entity from object JSON if present
        if let Some(ref object_json) = self.object {
            if record.attributes.contains_key("request") {
                let kind = self.get_kind_from_record(resource_type)?;
                let request_entity = self.json_to_versioned_entity(
                    object_json,
                    schema,
                    resource_type_namespace,
                    resource_type_namespace_name,
                    api_version,
                    &kind,
                )?;
                resource_builder.add_attr("request", request_entity);
            }
        }

        // Build stored entity from old_object JSON if present
        if let Some(ref old_object_json) = self.old_object {
            if record.attributes.contains_key("stored") {
                let kind = self.get_kind_from_record(resource_type)?;
                let stored_entity = self.json_to_versioned_entity(
                    old_object_json,
                    schema,
                    resource_type_namespace,
                    resource_type_namespace_name,
                    api_version,
                    &kind,
                )?;
                resource_builder.add_attr("stored", stored_entity);
            }
        }

        // Build the resource entity
        Ok(resource_builder.build(
            Name::unqualified_name(typed_resource_entity_id)
                .qualify_with_name(resource_type_namespace_name.as_ref()),
        ))
    }

    /// Helper function to find schema entity for apiGroup and resource.
    fn find_schema_entity_for_api_group_and_resource<'a>(
        &self,
        schema: &'a crate::cedar_authorizer::kube_invariants::Schema,
        api_group: &str,
        resource: &str,
    ) -> Option<(
        &'a Option<cedar_policy_core::ast::Name>,
        &'a cedar_policy_core::validator::json_schema::NamespaceDefinition<cedar_policy_core::validator::RawName>,
        cedar_policy_core::ast::UnreservedId,
        &'a cedar_policy_core::validator::json_schema::EntityType<cedar_policy_core::validator::RawName>,
    )> {
        use cedar_policy_core::ast::{Annotation, AnyId};
        use std::sync::LazyLock;

        static API_GROUP_ANNOTATION: LazyLock<AnyId> =
            LazyLock::new(|| "apiGroup".parse().unwrap());

        let fragment = schema.get_fragment();
        let (ns_name, ns) = fragment.0.iter().find(|(_, entity)| {
            match entity.annotations.0.get(&API_GROUP_ANNOTATION) {
                Some(Some(Annotation { val, .. })) => val.as_str() == api_group,
                _ => false,
            }
        })?;

        let resource_cedar_compatible_name = resource.replace("/", "_").parse().ok()?;
        ns.entity_types
            .get(&resource_cedar_compatible_name)
            .map(|entity_type| (ns_name, ns, resource_cedar_compatible_name, entity_type))
    }

    /// Helper function to convert entity type to record type.
    fn entity_to_record<'a>(
        &self,
        entity: &'a cedar_policy_core::validator::json_schema::EntityType<cedar_policy_core::validator::RawName>,
    ) -> Result<
        &'a cedar_policy_core::validator::json_schema::RecordType<cedar_policy_core::validator::RawName>,
        super::err::AuthorizerError,
    > {
        match &entity.kind {
            cedar_policy_core::validator::json_schema::EntityTypeKind::Standard(standard_type) => {
                // Inline the type_to_record logic to avoid lifetime issues
                // We return a reference to data within standard_type, which is part of entity
                match &standard_type.shape.0 {
                    cedar_policy_core::validator::json_schema::Type::Type { ty, .. } => match ty {
                        cedar_policy_core::validator::json_schema::TypeVariant::Record(record) => {
                            // Safe: record is part of ty which is part of standard_type which is part of entity
                            Ok(record)
                        }
                        _ => Err(super::err::AuthorizerError::UnexpectedSchemaShape(format!(
                            "Expected record type, got {ty:?}"
                        ))),
                    },
                    _ => Err(super::err::AuthorizerError::UnexpectedSchemaShape(format!(
                        "Expected record type, got {entity:?}"
                    ))),
                }
            }
            _ => Err(super::err::AuthorizerError::UnexpectedSchemaShape(format!(
                "Expected record type, got {entity:?}"
            ))),
        }
    }

    /// Helper function to get kind from record.
    fn get_kind_from_record(
        &self,
        record: &cedar_policy_core::validator::json_schema::EntityType<cedar_policy_core::validator::RawName>,
    ) -> Result<smol_str::SmolStr, super::err::AuthorizerError> {
        use cedar_policy_core::ast::AnyId;
        use std::sync::LazyLock;

        static KIND_ANNOTATION: LazyLock<AnyId> = LazyLock::new(|| "kind".parse().unwrap());

        record
            .annotations
            .0
            .get(&KIND_ANNOTATION)
            .into_iter()
            .flatten()
            .map(|a| a.val.clone())
            .next()
            .ok_or_else(|| {
                super::err::AuthorizerError::UnexpectedSchemaShape(
                    "schema should have kind annotation registered at GVR resource entity"
                        .to_string(),
                )
            })
    }

    /// Converts a Kubernetes object JSON to a versioned Cedar entity.
    /// This is a stub - will be fully implemented with JSON conversion logic.
    fn json_to_versioned_entity(
        &self,
        _json: &serde_json::Value,
        _schema: &std::sync::Arc<crate::cedar_authorizer::kube_invariants::Schema>,
        _resource_type_namespace: &cedar_policy_core::validator::json_schema::NamespaceDefinition<
            cedar_policy_core::validator::RawName,
        >,
        _resource_type_namespace_name: &Option<cedar_policy_core::ast::Name>,
        _api_version: &str,
        _kind: &smol_str::SmolStr,
    ) -> Result<crate::cedar_authorizer::BuiltEntity, super::err::AuthorizerError> {
        // TODO: Implement full JSON to entity conversion
        // For now, return an error indicating this needs to be implemented
        Err(super::err::AuthorizerError::UnexpectedSchemaShape(
            "JSON to entity conversion not yet implemented".to_string(),
        ))
    }
}


