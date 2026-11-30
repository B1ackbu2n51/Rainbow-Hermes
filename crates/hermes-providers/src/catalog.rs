//! Kanonischer 40-Provider-Katalog für Rainbow Hermes (Parität zum Upstream-Katalog).

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderProtocol {
    OpenAiChat,
    OpenAiResponses,
    AnthropicMessages,
    Gemini,
    BedrockConverse,
    VertexAi,
}

impl ProviderProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::Gemini => "gemini",
            Self::BedrockConverse => "bedrock_converse",
            Self::VertexAi => "vertex_ai",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProviderSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub default_base_url: &'static str,
    pub env_keys: &'static [&'static str],
    pub protocol: ProviderProtocol,
    pub local: bool,
    pub requires_api_key: bool,
}

pub const PROVIDER_CATALOG: &[ProviderSpec; 40] = &[
    ProviderSpec {
        id: "openai",
        display_name: "OpenAI",
        default_base_url: "https://api.openai.com/v1",
        env_keys: &["OPENAI_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "anthropic",
        display_name: "Anthropic",
        default_base_url: "https://api.anthropic.com/v1",
        env_keys: &["ANTHROPIC_API_KEY"],
        protocol: ProviderProtocol::AnthropicMessages,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "gemini",
        display_name: "Google Gemini",
        default_base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        env_keys: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "openrouter",
        display_name: "OpenRouter",
        default_base_url: "https://openrouter.ai/api/v1",
        env_keys: &["OPENROUTER_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "nous",
        display_name: "Nous Research Portal",
        default_base_url: "https://inference-api.nousresearch.com/v1",
        env_keys: &["NOUS_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "xai",
        display_name: "xAI (Grok)",
        default_base_url: "https://api.x.ai/v1",
        env_keys: &["XAI_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "deepseek",
        display_name: "DeepSeek",
        default_base_url: "https://api.deepseek.com/v1",
        env_keys: &["DEEPSEEK_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "mistral",
        display_name: "Mistral AI",
        default_base_url: "https://api.mistral.ai/v1",
        env_keys: &["MISTRAL_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "groq",
        display_name: "Groq",
        default_base_url: "https://api.groq.com/openai/v1",
        env_keys: &["GROQ_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "together",
        display_name: "Together AI",
        default_base_url: "https://api.together.xyz/v1",
        env_keys: &["TOGETHER_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "fireworks",
        display_name: "Fireworks AI",
        default_base_url: "https://api.fireworks.ai/inference/v1",
        env_keys: &["FIREWORKS_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "perplexity",
        display_name: "Perplexity",
        default_base_url: "https://api.perplexity.ai",
        env_keys: &["PERPLEXITY_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "cohere",
        display_name: "Cohere",
        default_base_url: "https://api.cohere.ai/compatibility/v1",
        env_keys: &["COHERE_API_KEY", "CO_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "cerebras",
        display_name: "Cerebras",
        default_base_url: "https://api.cerebras.ai/v1",
        env_keys: &["CEREBRAS_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "sambanova",
        display_name: "SambaNova",
        default_base_url: "https://api.sambanova.ai/v1",
        env_keys: &["SAMBANOVA_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "bedrock",
        display_name: "AWS Bedrock",
        default_base_url: "https://bedrock-runtime.us-east-1.amazonaws.com",
        env_keys: &["AWS_SECRET_ACCESS_KEY", "BEDROCK_API_KEY"],
        protocol: ProviderProtocol::BedrockConverse,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "vertex",
        display_name: "Google Vertex AI",
        default_base_url: "https://us-central1-aiplatform.googleapis.com/v1",
        env_keys: &["VERTEX_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"],
        protocol: ProviderProtocol::VertexAi,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "azure_openai",
        display_name: "Azure OpenAI",
        default_base_url: "https://YOUR_RESOURCE.openai.azure.com/openai/v1",
        env_keys: &["AZURE_OPENAI_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "ollama",
        display_name: "Ollama (Lokal)",
        default_base_url: "http://127.0.0.1:11434/v1",
        env_keys: &["OLLAMA_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: true,
        requires_api_key: false,
    },
    ProviderSpec {
        id: "lmstudio",
        display_name: "LM Studio (Lokal)",
        default_base_url: "http://127.0.0.1:1234/v1",
        env_keys: &["LMSTUDIO_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: true,
        requires_api_key: false,
    },
    ProviderSpec {
        id: "vllm",
        display_name: "vLLM (Lokal)",
        default_base_url: "http://127.0.0.1:8000/v1",
        env_keys: &["VLLM_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: true,
        requires_api_key: false,
    },
    ProviderSpec {
        id: "llamacpp",
        display_name: "llama.cpp Server",
        default_base_url: "http://127.0.0.1:8080/v1",
        env_keys: &["LLAMACPP_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: true,
        requires_api_key: false,
    },
    ProviderSpec {
        id: "huggingface",
        display_name: "Hugging Face Inference",
        default_base_url: "https://router.huggingface.co/v1",
        env_keys: &["HF_TOKEN", "HUGGINGFACE_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "deepinfra",
        display_name: "DeepInfra",
        default_base_url: "https://api.deepinfra.com/v1/openai",
        env_keys: &["DEEPINFRA_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "replicate",
        display_name: "Replicate",
        default_base_url: "https://api.replicate.com/v1",
        env_keys: &["REPLICATE_API_TOKEN"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "nvidia_nim",
        display_name: "NVIDIA NIM",
        default_base_url: "https://integrate.api.nvidia.com/v1",
        env_keys: &["NVIDIA_API_KEY", "NGC_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "novita",
        display_name: "Novita AI",
        default_base_url: "https://api.novita.ai/v3/openai",
        env_keys: &["NOVITA_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "siliconflow",
        display_name: "SiliconFlow",
        default_base_url: "https://api.siliconflow.cn/v1",
        env_keys: &["SILICONFLOW_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "dashscope",
        display_name: "Alibaba DashScope (Qwen)",
        default_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
        env_keys: &["DASHSCOPE_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "zhipu",
        display_name: "Zhipu AI (GLM)",
        default_base_url: "https://open.bigmodel.cn/api/paas/v4",
        env_keys: &["ZHIPUAI_API_KEY", "GLM_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "moonshot",
        display_name: "Moonshot AI (Kimi)",
        default_base_url: "https://api.moonshot.cn/v1",
        env_keys: &["MOONSHOT_API_KEY", "KIMI_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "minimax",
        display_name: "MiniMax",
        default_base_url: "https://api.minimax.chat/v1",
        env_keys: &["MINIMAX_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "baichuan",
        display_name: "Baichuan",
        default_base_url: "https://api.baichuan-ai.com/v1",
        env_keys: &["BAICHUAN_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "stepfun",
        display_name: "StepFun",
        default_base_url: "https://api.stepfun.com/v1",
        env_keys: &["STEPFUN_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "yi",
        display_name: "01.AI (Yi)",
        default_base_url: "https://api.lingyiwanwu.com/v1",
        env_keys: &["YI_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "ai21",
        display_name: "AI21 Labs",
        default_base_url: "https://api.ai21.com/studio/v1",
        env_keys: &["AI21_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "cloudflare_ai",
        display_name: "Cloudflare Workers AI",
        default_base_url: "https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/ai/v1",
        env_keys: &["CLOUDFLARE_API_TOKEN"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "github_models",
        display_name: "GitHub Models",
        default_base_url: "https://models.inference.ai.azure.com",
        env_keys: &["GITHUB_TOKEN"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "venice",
        display_name: "Venice AI",
        default_base_url: "https://api.venice.ai/api/v1",
        env_keys: &["VENICE_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: true,
    },
    ProviderSpec {
        id: "custom",
        display_name: "Custom / OpenAI-Compatible",
        default_base_url: "",
        env_keys: &["CUSTOM_API_KEY"],
        protocol: ProviderProtocol::OpenAiChat,
        local: false,
        requires_api_key: false,
    },
];

pub fn lookup_provider(id_or_alias: &str) -> Option<&'static ProviderSpec> {
    let norm = id_or_alias.trim().to_ascii_lowercase();
    let canonical = match norm.as_str() {
        "local" => "lmstudio",
        "zhipuai" | "glm" => "zhipu",
        "kimi" => "moonshot",
        "vertex_ai" | "google_vertex" => "vertex",
        "aws_bedrock" => "bedrock",
        "azure" => "azure_openai",
        "hf" => "huggingface",
        "cloudflare" => "cloudflare_ai",
        other => other,
    };
    PROVIDER_CATALOG.iter().find(|p| p.id == canonical)
}

fn cfg_or_env(configs: &HashMap<String, String>, key: &str) -> Option<String> {
    configs
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

pub fn resolve_provider_defaults(
    configs: &HashMap<String, String>,
    provider_name: &str,
) -> Option<(String, Option<String>)> {
    let spec = lookup_provider(provider_name)?;
    let mut base_url = match spec.id {
        "ollama" => cfg_or_env(configs, "OLLAMA_BASE_URL").unwrap_or_else(|| spec.default_base_url.to_string()),
        "lmstudio" => cfg_or_env(configs, "LMSTUDIO_BASE_URL").unwrap_or_else(|| spec.default_base_url.to_string()),
        "vllm" => cfg_or_env(configs, "VLLM_BASE_URL").unwrap_or_else(|| spec.default_base_url.to_string()),
        "llamacpp" => cfg_or_env(configs, "LLAMACPP_BASE_URL").unwrap_or_else(|| spec.default_base_url.to_string()),
        "nous" => cfg_or_env(configs, "portal.inference_url")
            .or_else(|| cfg_or_env(configs, "NOUS_BASE_URL"))
            .unwrap_or_else(|| spec.default_base_url.to_string()),
        "azure_openai" => cfg_or_env(configs, "AZURE_OPENAI_ENDPOINT")
            .unwrap_or_else(|| spec.default_base_url.to_string()),
        "bedrock" => {
            if let Some(explicit) = cfg_or_env(configs, "BEDROCK_BASE_URL") {
                if crate::protocols::detect_protocol(&explicit) == ProviderProtocol::BedrockConverse {
                    explicit
                } else {
                    let base_no_frag = explicit.split('#').next().unwrap_or(&explicit);
                    format!("{base_no_frag}#bedrock")
                }
            } else {
                let raw_region = cfg_or_env(configs, "AWS_REGION")
                    .or_else(|| cfg_or_env(configs, "AWS_DEFAULT_REGION"))
                    .unwrap_or_else(|| "us-east-1".to_string());
                let region: String = raw_region
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let region = if region.is_empty() { "us-east-1".to_string() } else { region };
                format!("https://bedrock-runtime.{region}.amazonaws.com")
            }
        }
        "vertex" => {
            if let Some(explicit) = cfg_or_env(configs, "VERTEX_BASE_URL") {
                if crate::protocols::detect_protocol(&explicit) == ProviderProtocol::VertexAi {
                    explicit
                } else {
                    let base_no_frag = explicit.split('#').next().unwrap_or(&explicit);
                    format!("{base_no_frag}#vertex")
                }
            } else {
                let raw_loc = cfg_or_env(configs, "GOOGLE_CLOUD_LOCATION")
                    .or_else(|| cfg_or_env(configs, "VERTEX_LOCATION"))
                    .unwrap_or_else(|| "us-central1".to_string());
                let loc: String = raw_loc
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let loc = if loc.is_empty() { "us-central1".to_string() } else { loc };
                if let Some(raw_proj) = cfg_or_env(configs, "GOOGLE_CLOUD_PROJECT")
                    .or_else(|| cfg_or_env(configs, "VERTEX_PROJECT"))
                {
                    let proj: String = raw_proj
                        .trim()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
                        .collect();
                    if proj.is_empty() || proj.contains("..") {
                        format!("https://{loc}-aiplatform.googleapis.com/v1")
                    } else {
                        format!("https://{loc}-aiplatform.googleapis.com/v1/projects/{proj}/locations/{loc}")
                    }
                } else {
                    format!("https://{loc}-aiplatform.googleapis.com/v1")
                }
            }
        }
        _ => {
            let env_base = format!("{}_BASE_URL", spec.id.to_ascii_uppercase());
            cfg_or_env(configs, &env_base).unwrap_or_else(|| spec.default_base_url.to_string())
        }
    };

    // Optionale Protokoll-Marker aus Config:
    // Responses-API für OpenAI/compatible, wenn `OPENAI_USE_RESPONSES_API=1` oder `model.protocol=responses`.
    let use_responses = matches!(
        cfg_or_env(configs, "model.protocol").as_deref(),
        Some("responses") | Some("openai_responses")
    ) || (spec.id == "openai"
        && matches!(
            cfg_or_env(configs, "OPENAI_USE_RESPONSES_API").as_deref(),
            Some("1") | Some("true")
        ));
    if use_responses
        && !base_url.is_empty()
        && crate::protocols::detect_protocol(&base_url) != ProviderProtocol::OpenAiResponses
    {
        let base_no_frag = base_url.split('#').next().unwrap_or(&base_url).to_string();
        base_url = format!("{base_no_frag}#responses");
    }

    let mut api_key = spec
        .env_keys
        .iter()
        .find_map(|k| cfg_or_env(configs, k))
        .or_else(|| cfg_or_env(configs, "CUSTOM_API_KEY"));

    if spec.id == "bedrock"
        && let (Some(ak), Some(sk)) = (
            cfg_or_env(configs, "AWS_ACCESS_KEY_ID"),
            cfg_or_env(configs, "AWS_SECRET_ACCESS_KEY"),
        )
    {
        let region = cfg_or_env(configs, "AWS_REGION")
            .or_else(|| cfg_or_env(configs, "AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".to_string());
        let sess = cfg_or_env(configs, "AWS_SESSION_TOKEN").unwrap_or_default();
        api_key = Some(if sess.is_empty() {
            format!("{ak}:{sk}:{region}")
        } else {
            format!("{ak}:{sk}:{region}:{sess}")
        });
    }

    Some((base_url, api_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_has_40_unique_canonical_providers_with_protocol_mapping() {
        assert_eq!(PROVIDER_CATALOG.len(), 40);
        let ids: HashSet<&str> = PROVIDER_CATALOG.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), 40, "provider ids must be unique");
        for expected in [
            "openai", "anthropic", "gemini", "openrouter", "nous", "bedrock", "vertex",
            "ollama", "lmstudio", "deepseek", "xai", "moonshot", "dashscope", "venice", "custom",
        ] {
            assert!(lookup_provider(expected).is_some(), "missing {expected}");
        }
        assert_eq!(lookup_provider("bedrock").unwrap().protocol, ProviderProtocol::BedrockConverse);
        assert_eq!(lookup_provider("vertex").unwrap().protocol, ProviderProtocol::VertexAi);
        assert_eq!(lookup_provider("glm").unwrap().id, "zhipu");
    }

    #[test]
    fn resolves_bedrock_vertex_and_responses_defaults() {
        let mut cfgs = HashMap::new();
        cfgs.insert("AWS_ACCESS_KEY_ID".into(), "AKIAEXAMPLE".into());
        cfgs.insert("AWS_SECRET_ACCESS_KEY".into(), "secret123".into());
        cfgs.insert("AWS_REGION".into(), "eu-central-1".into());
        let (b_url, b_key) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
        assert_eq!(b_url, "https://bedrock-runtime.eu-central-1.amazonaws.com");
        assert_eq!(b_key.as_deref(), Some("AKIAEXAMPLE:secret123:eu-central-1"));

        cfgs.insert("GOOGLE_CLOUD_PROJECT".into(), "my-proj".into());
        cfgs.insert("GOOGLE_CLOUD_LOCATION".into(), "europe-west4".into());
        let (v_url, _) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
        assert_eq!(
            v_url,
            "https://europe-west4-aiplatform.googleapis.com/v1/projects/my-proj/locations/europe-west4"
        );

        cfgs.insert("OPENAI_USE_RESPONSES_API".into(), "1".into());
        let (o_url, _) = resolve_provider_defaults(&cfgs, "openai").unwrap();
        assert!(o_url.ends_with("#responses"), "{o_url}");

        // Existing `#...` fragments on explicit BEDROCK_BASE_URL / VERTEX_BASE_URL must be stripped before `#bedrock` / `#vertex`
        cfgs.insert("BEDROCK_BASE_URL".into(), "https://proxy.example.com/v1#custom".into());
        let (b_explicit, _) = resolve_provider_defaults(&cfgs, "bedrock").unwrap();
        assert_eq!(b_explicit, "https://proxy.example.com/v1#bedrock");
        assert_eq!(crate::protocols::detect_protocol(&b_explicit), ProviderProtocol::BedrockConverse);

        cfgs.insert("VERTEX_BASE_URL".into(), "https://proxy.example.com/v1#openai".into());
        let (v_explicit, _) = resolve_provider_defaults(&cfgs, "vertex").unwrap();
        assert_eq!(v_explicit, "https://proxy.example.com/v1#vertex");
        assert_eq!(crate::protocols::detect_protocol(&v_explicit), ProviderProtocol::VertexAi);
    }
}
