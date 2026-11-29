//! An installed preset that no longer matches the binary's copy is
//! refused, and the refusal names the command that fixes it.

use std::collections::HashMap;

use tempfile::TempDir;
use wirken_agent::rate_limit::RateLimitConfig;
use wirken_zirkel::orchestrator::{OrchestratorConfig, OrchestratorError, run};

#[tokio::test]
async fn a_preset_install_that_no_longer_matches_names_the_reinstall() {
    let tmp = TempDir::new().unwrap();
    let preset_dir = tmp.path().join("zirkel");
    wirken_agent::bundled_presets::install_bundled_preset("zirkel", &preset_dir).unwrap();
    let skill_md = preset_dir.join("skills/aggregator/SKILL.md");
    let mut text = std::fs::read_to_string(&skill_md).unwrap();
    text.push('\n');
    std::fs::write(&skill_md, text).unwrap();

    let config = OrchestratorConfig {
        preset_dir,
        storage_dir: tmp.path().join("storage"),
        interests_path: tmp.path().join("storage/interests.toml"),
        rate_limit: RateLimitConfig::unrestricted_for_tests(),
        session_log: None,
        llm: None,
        llm_api_key: None,
        ollama_embed_base: String::new(),
        embed_model: String::new(),
        source_api_keys: HashMap::new(),
        perspectives_enabled: false,
        topic: None,
        max_perspectives: 0,
        max_related_topics: 0,
        per_topic_fanout_cap: 0,
        wikipedia_api_base: None,
        agent_id: None,
        skill_name: None,
    };
    let err = run(config).await.unwrap_err();
    assert!(matches!(err, OrchestratorError::LoadPreset(_)), "{err}");
    assert!(
        err.to_string()
            .ends_with("Reinstall the preset:\n    wirken preset install zirkel"),
        "{err}"
    );
}
