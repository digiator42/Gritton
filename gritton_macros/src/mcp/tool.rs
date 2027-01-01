use crate::core_parser::unwrap_arc_type;
use proc_macro::TokenStream;
use quote::quote;
use syn::{
    parse::{Parse, ParseStream},
    parse_macro_input, Error, FnArg, ItemFn, LitBool, LitStr, Pat, ReturnType, Token, Type,
};

/// Arguments accepted by `#[mcp_tool(...)]`.
///
/// ```ignore
/// #[mcp_tool(
///     name = "search_users",
///     description = "Search users by email",
///     schema = { "type": "object", "properties": { "q": { "type": "string" } } },
///     required_role = "Admin",
///     enabled = true,
///     service = "UserService"
/// )]
/// ```
#[derive(Default)]
pub struct ToolArgs {
    pub name: Option<LitStr>,
    pub description: Option<LitStr>,
    /// The raw JSON text of the input schema.
    pub schema: Option<String>,
    pub required_role: Option<LitStr>,
    pub enabled: Option<bool>,
    pub service: Option<LitStr>,
}

impl Parse for ToolArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut args = ToolArgs::default();

        while !input.is_empty() {
            let ident = input.parse::<syn::Ident>()?;
            input.parse::<Token![=]>()?;

            match ident.to_string().as_str() {
                "name" => args.name = Some(input.parse()?),
                "description" => args.description = Some(input.parse()?),
                "required_role" => args.required_role = Some(input.parse()?),
                "service" => args.service = Some(input.parse()?),
                "enabled" => {
                    let literal: LitBool = input.parse()?;
                    args.enabled = Some(literal.value());
                }
                // The schema is an arbitrary JSON document, so it is validated
                // and captured as text.
                "schema" => args.schema = Some(parse_schema(input)?),
                other => {
                    return Err(Error::new(
                        ident.span(),
                        format!(
                            "Unknown argument `{}` for #[mcp_tool]. Expected one of: \
                             name, description, schema, required_role, enabled, service",
                            other
                        ),
                    ))
                }
            }

            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(args)
    }
}

/// Capture the schema, which must be given as a JSON string literal.
///
/// ```ignore
/// schema = r#"{"type": "object", "properties": {"q": {"type": "string"}}}"#
/// ```
///
/// A bare `{ .. }` block cannot be used here: rustc parses every attribute's
/// arguments as a *meta item* before the macro ever runs, and a quoted key like
/// `"type":` is not valid meta syntax. Validating the JSON at expansion time
/// also turns a malformed schema into a compile error pointing at the schema
/// rather than a panic at server startup.
fn parse_schema(input: ParseStream) -> syn::Result<String> {
    let literal: LitStr = input.parse().map_err(|_| {
        Error::new(
            input.span(),
            "expected a JSON object in a string literal, e.g. \
             schema = r#\"{\"type\": \"object\"}\"#",
        )
    })?;

    let text = literal.value();

    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(value) if value.is_object() => Ok(text),
        Ok(_) => Err(Error::new(
            literal.span(),
            "the `schema` of #[mcp_tool] must be a JSON *object*",
        )),
        Err(error) => Err(Error::new(
            literal.span(),
            format!("the `schema` of #[mcp_tool] is not valid JSON: {}", error),
        )),
    }
}

pub fn expand_mcp_tool(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as ToolArgs);
    let input = parse_macro_input!(item as ItemFn);

    match build_tool(args, input) {
        Ok(stream) => stream.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

fn build_tool(args: ToolArgs, input: ItemFn) -> syn::Result<proc_macro2::TokenStream> {
    let fn_ident = &input.sig.ident;
    let fn_name_str = LitStr::new(&fn_ident.to_string(), fn_ident.span());

    let name = args.name.clone().unwrap_or_else(|| fn_name_str.clone());
    let description = args.description.clone().unwrap_or_else(|| {
        LitStr::new(
            &format!("The '{}' tool", name.value()),
            fn_ident.span(),
        )
    });
    let service = args.service.clone().unwrap_or_else(|| LitStr::new("", fn_ident.span()));

    let enabled = LitBool::new(args.enabled.unwrap_or(true), fn_ident.span());

    let role_tokens = match &args.required_role {
        Some(role) => quote!(Some(#role)),
        None => quote!(None),
    };

    let schema_tokens = match &args.schema {
        Some(json) => {
            // Already proven to be a JSON object during expansion.
            let json = LitStr::new(json, fn_ident.span());
            quote!(|| -> ::gritton::deps::serde_json::Value {
                ::gritton::deps::serde_json::from_str(#json)
                    .expect("#[mcp_tool] schema validated at compile time")
            })
        }
        None => quote!(|| -> ::gritton::deps::serde_json::Value {
            ::gritton::mcp::schema::empty_object_schema()
        }),
    };

    let signature = ToolSignature::parse(&input)?;

    let call = signature.build_call(fn_ident)?;

    // The handler must be a non-capturing closure so it coerces to the
    // `McpToolFn` function pointer that the const inventory entry needs.
    let expanded = quote! {
        #input

        ::gritton::inventory::submit! {
            ::gritton::mcp::tool::McpToolRegistration {
                name: #name,
                description: #description,
                service: #service,
                input_schema: #schema_tokens,
                required_role: #role_tokens,
                enabled_by_default: #enabled,
                handler: |__gritton_ctx, __gritton_args| ::std::boxed::Box::pin(async move {
                    #call
                }),
            }
        }
    };

    Ok(expanded)
}

/// The parsed parameter shape of a tool handler.
///
/// Parameters are classified by type, in any order, and each framework
/// parameter is optional — handlers declare only what they need:
///
/// ```ignore
/// async fn tool(ctx: AppContext, args: SearchArgs) -> Result<..>  // classic
/// async fn tool(args: SearchArgs) -> Result<..>                       // args only
/// async fn tool(infra: InfraContext, args: SearchArgs) -> Result<..>         // infra + args
/// async fn tool(ctx: AppContext, infra: InfraContext, args: SearchArgs)  // all three
/// async fn tool(ctx: AppContext, args: SearchArgs, db: Arc<Db>)   // trailing DI
/// async fn tool() -> Result<..>                                       // no params
/// ```
///
/// The first parameter that is neither `AppContext` nor `InfraContext` is the
/// JSON argument payload; any further such parameters are trailing DI
/// injected from the global container, as before.
struct ToolSignature {
    /// Handler parameters in declaration order, for the call site.
    order: Vec<ParamKind>,
    /// `(binding, by_reference)` when the handler takes a context.
    ctx: Option<(syn::Ident, bool)>,
    /// `(binding, kind)` when the handler takes infrastructure directly.
    infra: Option<(syn::Ident, InfraKind)>,
    /// `(binding, type, mode)` when the handler takes an argument payload.
    args: Option<(syn::Ident, Type, ArgsMode)>,
    /// Trailing DI parameter types, in declaration order.
    di_types: Vec<Type>,
    /// The `Ok(..)` payload is serialized to JSON unless it already is.
    return_mode: ReturnMode,
}

enum ParamKind {
    Ctx,
    InfraContext,
    Args,
    Di(usize),
}

#[derive(Clone, Copy)]
enum InfraKind {
    Owned,
    Arc,
    Ref,
}

enum ArgsMode {
    /// The second parameter is `serde_json::Value` and is passed through.
    Raw,
    /// The second parameter is a concrete type deserialized from JSON.
    Typed,
}

enum ReturnMode {
    /// Return `Result<Value, _>`; the payload is already JSON.
    Raw,
    /// Return `Result<T, _>`; the payload is serialized with `to_value`.
    Typed,
}

impl ToolSignature {
    fn parse(function: &ItemFn) -> syn::Result<Self> {
        let inputs: Vec<&FnArg> = function
            .sig
            .inputs
            .iter()
            .filter(|arg| matches!(arg, FnArg::Typed(_)))
            .collect();

        let mut order: Vec<ParamKind> = Vec::new();
        let mut ctx: Option<(syn::Ident, bool)> = None;
        let mut infra: Option<(syn::Ident, InfraKind)> = None;
        let mut args: Option<(syn::Ident, Type, ArgsMode)> = None;
        let mut di_types: Vec<Type> = Vec::new();

        for arg in &inputs {
            let binding = binding_ident(arg)?;
            if is_app_context(arg) {
                if ctx.is_some() {
                    return Err(Error::new_spanned(
                        arg,
                        "#[mcp_tool] handlers take at most one `AppContext` parameter",
                    ));
                }
                ctx = Some((binding, takes_context_reference(arg)));
                order.push(ParamKind::Ctx);
            } else if let Some(kind) = infra_kind(arg) {
                if infra.is_some() {
                    return Err(Error::new_spanned(
                        arg,
                        "#[mcp_tool] handlers take at most one `InfraContext` parameter",
                    ));
                }
                infra = Some((binding, kind));
                order.push(ParamKind::InfraContext);
            } else if args.is_none() {
                let args_type = typed(arg)?.clone();
                let args_mode = if is_json_value(&args_type) {
                    ArgsMode::Raw
                } else {
                    ArgsMode::Typed
                };
                args = Some((binding, args_type, args_mode));
                order.push(ParamKind::Args);
            } else {
                di_types.push(typed(arg)?.clone());
                order.push(ParamKind::Di(di_types.len() - 1));
            }
        }

        let return_mode = match output_type(function) {
            Some(ty) if is_json_value(&ty) => ReturnMode::Raw,
            Some(_) => ReturnMode::Typed,
            None => {
                return Err(Error::new_spanned(
                    &function.sig.output,
                    "#[mcp_tool] handlers must return a Result",
                ))
            }
        };

        Ok(Self {
            order,
            ctx,
            infra,
            args,
            di_types,
            return_mode,
        })
    }

    /// Build the body of the boxed future that `inventory` stores.
    fn build_call(&self, callee: &syn::Ident) -> syn::Result<proc_macro2::TokenStream> {
        // Bindings are emitted infra-first: the context is moved into its
        // binding when taken by value, so anything derived from it must be
        // computed before that move.
        let mut bindings = proc_macro2::TokenStream::new();

        if let Some((infra_name, kind)) = &self.infra {
            let infra_expr = match kind {
                InfraKind::Owned => quote!((*__gritton_ctx.infra).clone()),
                InfraKind::Arc => quote!(__gritton_ctx.infra.clone()),
                InfraKind::Ref => quote!(&*__gritton_ctx.infra),
            };
            bindings.extend(quote! { let #infra_name = #infra_expr; });
        }

        if let Some((ctx_name, by_reference)) = &self.ctx {
            let ctx_expr = if *by_reference {
                quote!(&__gritton_ctx)
            } else {
                quote!(__gritton_ctx)
            };
            bindings.extend(quote! { let #ctx_name = #ctx_expr; });
        }

        if let Some((args_name, args_type, args_mode)) = &self.args {
            let args_expr = match args_mode {
                // Both arms read from the closure parameter; the handler's
                // own parameter names are rebound so the call site reads
                // exactly as the developer wrote it.
                ArgsMode::Raw => quote!(__gritton_args),
                // The target type is named explicitly rather than inferred,
                // so the deserialization can never fall back to `()`.
                ArgsMode::Typed => quote! {
                    ::gritton::deps::serde_json::from_value::<#args_type>(__gritton_args)
                        .map_err(|__error| {
                            ::gritton::mcp::protocol::McpError::InvalidParams(
                                ::std::format!(
                                    "invalid arguments for this tool: {}",
                                    __error
                                )
                            )
                        })?
                },
            };
            bindings.extend(quote! { let #args_name = #args_expr; });
        }

        // Trailing DI bindings, resolved like HTTP handlers: `CONTEXT`
        // stores `Arc<T>` keyed by `T`, so an `Arc<T>` parameter takes the
        // Arc and a plain `T` parameter clones out of it.
        let mut di_bindings: Vec<(syn::Ident, bool)> = Vec::new();
        for (index, ty) in self.di_types.iter().enumerate() {
            let (is_arc, inner) = unwrap_arc_type(ty);
            let name =
                syn::Ident::new(&format!("__gritton_di_{index}"), proc_macro2::Span::call_site());
            bindings.extend(quote! {
                let #name = ::gritton::core::ioc::CONTEXT.resolve::<#inner>().ok_or_else(|| {
                    ::gritton::mcp::protocol::McpError::Internal(::std::format!(
                        "DI Error: Missing component '{}'",
                        ::std::stringify!(#inner)
                    ))
                })?;
            });
            di_bindings.push((name, is_arc));
        }

        // Call arguments in the handler's own declaration order.
        let mut call_args: Vec<proc_macro2::TokenStream> = Vec::new();
        for kind in &self.order {
            match kind {
                ParamKind::Ctx => {
                    let name = &self.ctx.as_ref().expect("classified ctx").0;
                    call_args.push(quote! { #name });
                }
                ParamKind::InfraContext => {
                    let name = &self.infra.as_ref().expect("classified infra").0;
                    call_args.push(quote! { #name });
                }
                ParamKind::Args => {
                    let name = &self.args.as_ref().expect("classified args").0;
                    call_args.push(quote! { #name });
                }
                ParamKind::Di(index) => {
                    let (name, is_arc) = &di_bindings[*index];
                    if *is_arc {
                        call_args.push(quote! { #name });
                    } else {
                        call_args.push(quote! { (*#name).clone() });
                    }
                }
            }
        }

        // `Result<Value, _>` yields JSON directly; any other payload type is
        // serialized. Both go through `map_err` so a handler may return either
        // `String` or `McpError` as its failure type.
        let serialize = match self.return_mode {
            ReturnMode::Raw => quote!(__ok),
            ReturnMode::Typed => quote! {
                ::gritton::deps::serde_json::to_value(__ok).map_err(|__error| {
                    ::gritton::mcp::protocol::McpError::Internal(
                        ::std::format!(
                            "the tool returned a value that is not JSON-serializable: {}",
                            __error
                        )
                    )
                })?
            },
        };

        Ok(quote! {
            #bindings
            #callee(#(#call_args),*)
                .await
                .map_err(::gritton::mcp::protocol::McpError::from)
                .and_then(|__ok| -> ::std::result::Result<::gritton::deps::serde_json::Value, ::gritton::mcp::protocol::McpError> {
                    Ok(#serialize)
                })
        })
    }
}

fn binding_ident(arg: &FnArg) -> syn::Result<syn::Ident> {
    match arg {
        FnArg::Typed(typed) => match &*typed.pat {
            Pat::Ident(ident) => Ok(ident.ident.clone()),
            other => Err(Error::new_spanned(other, "expected a named parameter")),
        },
        FnArg::Receiver(_) => Err(Error::new(
            proc_macro2::Span::call_site(),
            "#[mcp_tool] handlers must be free functions, not methods",
        )),
    }
}

fn typed(arg: &FnArg) -> syn::Result<&Type> {
    match arg {
        FnArg::Typed(typed) => Ok(&typed.ty),
        FnArg::Receiver(_) => Err(Error::new(
            proc_macro2::Span::call_site(),
            "#[mcp_tool] handlers must be free functions, not methods",
        )),
    }
}

fn is_app_context(arg: &FnArg) -> bool {
    let ty = match typed(arg) {
        Ok(ty) => ty,
        Err(_) => return false,
    };

    let rendered = quote!(#ty).to_string();
    rendered.ends_with("AppContext")
}

/// Classifies an `InfraContext` parameter: owned, `Arc<InfraContext>`, or `&InfraContext`
/// (by-value `InfraContext` is cloned out of the context's shared `Arc<InfraContext>`).
fn infra_kind(arg: &FnArg) -> Option<InfraKind> {
    let ty = typed(arg).ok()?;
    let rendered = quote!(#ty).to_string().replace(' ', "");
    if rendered == "Arc<InfraContext>" || rendered.ends_with("::Arc<InfraContext>") {
        Some(InfraKind::Arc)
    } else if rendered == "&InfraContext" || rendered.ends_with("::InfraContext") && rendered.starts_with('&') {
        Some(InfraKind::Ref)
    } else if rendered == "InfraContext" || rendered.ends_with("::InfraContext") {
        Some(InfraKind::Owned)
    } else {
        None
    }
}

/// Whether the handler wants the context by reference.
///
/// Both forms are supported and both are idiomatic — a handler that only reads
/// the context should not have to take ownership of it. Mirrors the behaviour
/// of `#[mcp_resource]`.
fn takes_context_reference(arg: &FnArg) -> bool {
    matches!(typed(arg), Ok(Type::Reference(_)))
}

fn is_json_value(ty: &Type) -> bool {
    quote!(#ty).to_string().replace(' ', "").ends_with("Value")
}

/// The `Ok(..)` type inside `Result<_, _>`.
fn output_type(function: &ItemFn) -> Option<Type> {
    let return_type = match &function.sig.output {
        ReturnType::Default => return None,
        ReturnType::Type(_, ty) => ty,
    };

    if let Type::Path(path) = &**return_type {
        let segment = path.path.segments.last()?;
        if segment.ident != "Result" {
            return None;
        }
        let arguments = match &segment.arguments {
            syn::PathArguments::AngleBracketed(args) => args,
            _ => return None,
        };
        return arguments.args.iter().find_map(|arg| match arg {
            syn::GenericArgument::Type(ty) => Some(ty.clone()),
            _ => None,
        });
    }

    None
}