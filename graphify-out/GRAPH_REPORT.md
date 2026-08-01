# Graph Report - .  (2026-08-01)

## Corpus Check
- 389 files · ~252,324 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 3084 nodes · 6969 edges · 188 communities (157 shown, 31 thin omitted)
- Extraction: 94% EXTRACTED · 6% INFERRED · 0% AMBIGUOUS · INFERRED: 384 edges (avg confidence: 0.82)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- API Service
- MMDB Enrichment
- Crawler Runtime
- Postgres Adapter
- Postgres Adapter
- Peer Session
- Wire Protocol
- Crawler Runtime
- Web Frontend
- API Service
- Desktop App
- Postgres Adapter
- Web Frontend
- Postgres Adapter
- Crawler Runtime
- Web Frontend
- Terraform Infra
- Nodestatus
- Crawler App
- Web Frontend
- Web Frontend
- Crawler Runtime
- Postgres Adapter
- Peer Session
- Web Frontend
- Postgres Adapter
- API Service
- Web Frontend
- Testkit Fixtures
- Desktop App
- Postgres Adapter
- API Service
- Desktop App
- Testkit Fixtures
- Crawler Runtime
- Crawler Runtime
- Crawler Runtime
- Web Frontend
- Wire Protocol
- Postgres Adapter
- Desktop App
- API Service
- API Service
- Postgres Adapter
- Web Frontend
- Desktop App
- Web Frontend
- Crawler Design
- Wire Protocol
- Web Frontend
- Web Frontend
- Postgres Adapter
- Desktop App
- Web Frontend
- Web Frontend
- API Service
- Desktop App
- Web Frontend
- Crawler Runtime
- API Service
- Web Frontend
- Wire Protocol
- API Service
- Wire Protocol
- Web Frontend
- Web Frontend
- Web Frontend
- Crawler Runtime
- API Service
- API Service
- Storage Benchmark
- Desktop App
- Desktop App
- Desktop App
- Desktop App
- Web Frontend
- Postgres Adapter
- Crawler Runtime
- Storage Benchmark
- API Service
- Desktop App
- Desktop App
- Desktop App
- Web Frontend
- Wire Protocol
- GitHub Workflow
- Web Frontend
- Web Frontend
- Postgres Adapter
- Crawler Runtime
- Wire Protocol
- Unreachable Recovery
- GitHub Workflow
- Desktop App
- Desktop App
- Wire Protocol
- Tests
- Make Cargo Commands
- API Service
- API Service
- API Service
- API Service
- API Service
- API Service
- API Service
- Desktop App
- Desktop App
- Web Frontend
- Web Frontend
- AWS Deployment
- AWS Deployment
- Scripts
- Address Discovery Flow
- API Service
- Crawler App
- Web Frontend
- Module Split
- Wire Protocol
- PostgreSQL Backend
- Storage Benchmark
- Desktop App
- Desktop App
- Desktop App
- Compose Services
- Agent Observability
- AWS Deployment
- Graphify Tooling
- Desktop App
- Desktop App
- Desktop App
- Web Frontend
- Wire Protocol
- Storage Benchmark
- Crawler Recovery
- Desktop App
- Desktop App
- Web Frontend
- Web Frontend
- Tor Reachability
- Crawler Runtime
- Web Frontend
- Web Frontend
- Web Frontend
- Postgres Adapter
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Web Frontend
- Web Frontend
- Web Frontend
- Desktop App
- Documentation
- Storage Benchmark
- Storage Benchmark
- Commit Msg
- Linux Infra
- Linux Infra
- Linux Infra
- Crawler Runtime
- Scripts
- Scripts
- Headers Sync Flow
- Desktop App
- Documentation
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark
- Storage Benchmark

## God Nodes (most connected - your core abstractions)
1. `CrawlerRepositoryError` - 132 edges
2. `CrawlEndpoint` - 66 edges
3. `CrawlRunId` - 52 edges
4. `request()` - 48 edges
5. `CrawlRunCheckpoint` - 42 edges
6. `read_message()` - 41 edges
7. `AppState` - 37 edges
8. `fixture_app()` - 35 edges
9. `ApiError` - 31 edges
10. `PersistedNodeObservation` - 31 edges

## Surprising Connections (you probably didn't know these)
- `Project Summary` --semantically_similar_to--> `btc-network`  [INFERRED] [semantically similar]
  AGENTS.md → README.md
- `Maintenance Rule` --semantically_similar_to--> `Contributing Guide`  [INFERRED] [semantically similar]
  AGENTS.md → CONTRIBUTING.md
- `Maintenance Rule` --semantically_similar_to--> `Claude Guidance`  [INFERRED] [semantically similar]
  AGENTS.md → CLAUDE.md
- `Layered Architecture` --semantically_similar_to--> `Module Split`  [INFERRED] [semantically similar]
  CLAUDE.md → .claude/rules/architecture.md
- `Current Implementation State` --semantically_similar_to--> `Current Capabilities`  [INFERRED] [semantically similar]
  CLAUDE.md → README.md

## Import Cycles
- 2-file cycle: `crates/btc-network/src/wire/codec.rs -> crates/btc-network/src/wire/message.rs -> crates/btc-network/src/wire/codec.rs`

## Hyperedges (group relationships)
- **Architecture Boundary Guidance** — agents_non_negotiable_boundaries, claude_layered_architecture, contributing_layer_selection, _claude_rules_architecture_separation_of_concerns [INFERRED 0.95]
- **Graphify Operation Modes** — _codex_skills_graphify_skill_graphify_pipeline, _codex_skills_graphify_references_extraction_spec_extraction_prompt, _codex_skills_graphify_references_update_incremental_update, _codex_skills_graphify_references_query_query_expansion, _codex_skills_graphify_references_exports_extra_exports [INFERRED 0.85]
- **Local Crawler API Infrastructure** — docker_compose_compose_stack, apps_crawler_readme_compose_profiles, apps_crawler_readme_typical_local_flow, apps_api_readme_api_app, readme_running_commands [INFERRED 0.85]
- **Web and Desktop Adapter Boundary** — apps_desktop_readme_tauri_desktop_shell, apps_web_readme_primary_web_frontend, docs_agents_frontend_architecture_frontend_api_boundary, docs_agents_architecture_decisions_shared_rust_boundary [INFERRED 0.85]
- **Crawler Analytics Persistence Stack** — compose_api_api_service, compose_crawler_crawler_service, compose_postgres_postgres_service, crates_btc_network_postgres_readme_postgres_storage_adapter, crates_btc_network_postgres_readme_crawler_analytics_reader [INFERRED 0.85]
- **Network Risk Semantics** — apps_web_src_content_risk_articles_identity_concentration_identity_concentration_article, apps_web_src_lib_api_api_agents_sybil_metrics_endpoint, docs_design_docs_bndd_0001_bndd_0001_risk_metrics, apps_web_src_content_risk_articles_identity_concentration_crawler_visible_evidence [INFERRED 0.85]
- **Monthly Partitioned Benchmark Runs** — docs_design_docs_bndd_0002_benchmark_results_20260316t010417z_preset_small_part_monthly_obs_250000_endpoints_25000_days_14_timings_small_benchmark_run, docs_design_docs_bndd_0002_benchmark_results_20260316t010426z_preset_medium_part_monthly_obs_1000000_endpoints_100000_days_30_timings_medium_benchmark_run, docs_design_docs_bndd_0002_benchmark_results_20260316t010446z_preset_large_part_monthly_obs_5000000_endpoints_500000_days_60_timings_large_benchmark_run [INFERRED 0.85]
- **Shared q1-q7 Analytical Workload** — docs_design_docs_bndd_0002_benchmark_results_20260316t010417z_preset_small_part_monthly_obs_250000_endpoints_25000_days_14_clickhouse_queries_clickhouse_query_suite, docs_design_docs_bndd_0002_benchmark_results_20260316t010417z_preset_small_part_monthly_obs_250000_endpoints_25000_days_14_timescaledb_queries_timescaledb_query_suite, docs_design_docs_bndd_0002_benchmark_results_20260316t010426z_preset_medium_part_monthly_obs_1000000_endpoints_100000_days_30_clickhouse_queries_clickhouse_query_suite, docs_design_docs_bndd_0002_benchmark_results_20260316t010426z_preset_medium_part_monthly_obs_1000000_endpoints_100000_days_30_timescaledb_queries_timescaledb_query_suite, docs_design_docs_bndd_0002_benchmark_results_20260316t010446z_preset_large_part_monthly_obs_5000000_endpoints_500000_days_60_clickhouse_queries_clickhouse_query_suite, docs_design_docs_bndd_0002_benchmark_results_20260316t010446z_preset_large_part_monthly_obs_5000000_endpoints_500000_days_60_timescaledb_queries_timescaledb_query_suite [INFERRED 0.95]
- **TimescaleDB Columnstore Compression Across Scales** — docs_design_docs_bndd_0002_benchmark_results_20260316t010417z_preset_small_part_monthly_obs_250000_endpoints_25000_days_14_timescaledb_columnstore_stats_columnstore_stats, docs_design_docs_bndd_0002_benchmark_results_20260316t010426z_preset_medium_part_monthly_obs_1000000_endpoints_100000_days_30_timescaledb_columnstore_stats_columnstore_stats, docs_design_docs_bndd_0002_benchmark_results_20260316t010446z_preset_large_part_monthly_obs_5000000_endpoints_500000_days_60_timescaledb_columnstore_stats_columnstore_stats, docs_design_docs_bndd_0002_benchmark_results_20260316t010708z_preset_medium_part_monthly_obs_2000000_endpoints_150000_days_30_timescaledb_columnstore_stats_columnstore_stats [INFERRED 0.95]
- **PostgreSQL Crawler Analytics Default** — docs_design_docs_bndd_0007_bndd_0007_postgresql_default_backend, docs_design_docs_bndd_0006_bndd_0006_public_read_only_analytics_api, docs_design_docs_bndd_0011_bndd_0011_private_postgresql_vm_boundary, docs_design_docs_bndd_0012_bndd_0012_unreachable_nodes_table [INFERRED 0.85]
- **Crawler Pressure And Recovery Controls** — docs_design_docs_bndd_0009_bndd_0009_max_in_flight_connects, docs_design_docs_bndd_0009_bndd_0009_delayed_retry_requeueing, docs_design_docs_bndd_0010_bndd_0010_optional_tor_reachability_layer, docs_design_docs_bndd_0012_bndd_0012_recover_unreachable_subcommand [INFERRED 0.85]
- **Backend Decision Evolution** — docs_design_docs_bndd_0002_benchmark_results_20260316t010708z_preset_medium_part_monthly_obs_2000000_endpoints_150000_days_30_timings_clickhouse_benchmark_advantage, docs_design_docs_bndd_0005_bndd_0005_clickhouse_crawler_persistence, docs_design_docs_bndd_0007_bndd_0007_postgresql_default_backend, docs_design_docs_bndd_0008_bndd_0008_fresh_start_rerun_recovery [INFERRED 0.75]
- **Terraform Remote State Flow** — infra_terraform_bootstrap_readme_bootstrap_state_bucket, infra_terraform_bootstrap_readme_backend_outputs, infra_terraform_envs_prod_readme_prod_backend_config, infra_terraform_readme_guarded_apply_workflow [EXTRACTED 1.00]
- **Production Host Bootstrap Pattern** — infra_terraform_envs_prod_readme_linux_cloud_init_locals, infra_linux_cloud_init_postgres_postgresql_cloud_init, infra_terraform_envs_prod_readme_first_boot_bootstrap_only, infra_terraform_envs_prod_readme_linux_host_runtime [INFERRED 0.85]
- **Operator Review Controls** — infra_terraform_readme_guarded_apply_workflow, scripts_readme_validate_semantic_subject_sh, scripts_readme_test_summary_sh, infra_terraform_envs_prod_readme_incremental_resource_materialization [INFERRED 0.75]
- **Desktop Standard Icon Variants** — apps_desktop_src_tauri_icons_128x128_standard_app_icon, apps_desktop_src_tauri_icons_128x128_2x_standard_app_icon, apps_desktop_src_tauri_icons_32x32_standard_app_icon, apps_desktop_src_tauri_icons_64x64_standard_app_icon [INFERRED 0.95]
- **Windows Square Logo Variants** — apps_desktop_src_tauri_icons_square107x107logo_windows_square_logo, apps_desktop_src_tauri_icons_square142x142logo_windows_square_logo, apps_desktop_src_tauri_icons_square150x150logo_windows_square_logo, apps_desktop_src_tauri_icons_square284x284logo_windows_square_logo, apps_desktop_src_tauri_icons_square30x30logo_windows_square_logo, apps_desktop_src_tauri_icons_square310x310logo_windows_square_logo, apps_desktop_src_tauri_icons_square44x44logo_windows_square_logo, apps_desktop_src_tauri_icons_square71x71logo_windows_square_logo, apps_desktop_src_tauri_icons_square89x89logo_windows_square_logo, apps_desktop_src_tauri_icons_storelogo_windows_store_logo [INFERRED 0.95]
- **Android Launcher Icon Variants** — apps_desktop_src_tauri_icons_android_mipmap_hdpi_ic_launcher_android_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_hdpi_ic_launcher_foreground_android_launcher_foreground, apps_desktop_src_tauri_icons_android_mipmap_hdpi_ic_launcher_round_android_round_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_mdpi_ic_launcher_android_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_mdpi_ic_launcher_foreground_android_launcher_foreground, apps_desktop_src_tauri_icons_android_mipmap_mdpi_ic_launcher_round_android_round_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_xhdpi_ic_launcher_android_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_xhdpi_ic_launcher_foreground_android_launcher_foreground, apps_desktop_src_tauri_icons_android_mipmap_xhdpi_ic_launcher_round_android_round_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_xxhdpi_ic_launcher_android_launcher_icon, apps_desktop_src_tauri_icons_android_mipmap_xxhdpi_ic_launcher_foreground_android_launcher_foreground [INFERRED 0.95]
- **Shared btc-network Icon Renditions** — apps_desktop_src_tauri_icons_icon_svg_vector_icon, apps_desktop_src_tauri_icons_icon_png_icon, apps_desktop_src_tauri_icons_android_mipmap_xxxhdpi_ic_launcher_image, apps_desktop_src_tauri_icons_ios_appicon_512_2x_image [INFERRED 0.95]
- **Android Launcher Icon Family** — apps_desktop_src_tauri_icons_android_mipmap_xxhdpi_ic_launcher_round_image, apps_desktop_src_tauri_icons_android_mipmap_xxxhdpi_ic_launcher_image, apps_desktop_src_tauri_icons_android_mipmap_xxxhdpi_ic_launcher_foreground_image, apps_desktop_src_tauri_icons_android_mipmap_xxxhdpi_ic_launcher_round_image [INFERRED 0.85]
- **iOS App Icon Rendition Family** — apps_desktop_src_tauri_icons_ios_appicon_20x20_1x_image, apps_desktop_src_tauri_icons_ios_appicon_20x20_2x_1_image, apps_desktop_src_tauri_icons_ios_appicon_20x20_2x_image, apps_desktop_src_tauri_icons_ios_appicon_20x20_3x_image, apps_desktop_src_tauri_icons_ios_appicon_29x29_1x_image, apps_desktop_src_tauri_icons_ios_appicon_29x29_2x_1_image, apps_desktop_src_tauri_icons_ios_appicon_29x29_2x_image, apps_desktop_src_tauri_icons_ios_appicon_29x29_3x_image, apps_desktop_src_tauri_icons_ios_appicon_40x40_1x_image, apps_desktop_src_tauri_icons_ios_appicon_40x40_2x_1_image, apps_desktop_src_tauri_icons_ios_appicon_40x40_2x_image, apps_desktop_src_tauri_icons_ios_appicon_40x40_3x_image, apps_desktop_src_tauri_icons_ios_appicon_512_2x_image, apps_desktop_src_tauri_icons_ios_appicon_60x60_2x_image, apps_desktop_src_tauri_icons_ios_appicon_60x60_3x_image, apps_desktop_src_tauri_icons_ios_appicon_76x76_1x_image, apps_desktop_src_tauri_icons_ios_appicon_76x76_2x_image, apps_desktop_src_tauri_icons_ios_appicon_83_5x83_5_2x_image [INFERRED 0.85]
- **btc-network App Icon Variants** — apps_web_public_apple_touch_icon_app_icon, apps_web_public_favicon_128x128_app_icon, apps_web_public_favicon_64x64_app_icon, apps_web_public_icon_512_app_icon, apps_web_public_icon_btc_network_desktop_icon [INFERRED 0.95]
- **Crawl Execution Flow** — docs_design_docs_bndd_0001_crawler_first_design_dns_seeds, docs_design_docs_bndd_0001_crawler_first_design_crawler, docs_design_docs_bndd_0001_crawler_first_design_btc_network, docs_design_docs_bndd_0001_crawler_first_design_addr_addrv2, docs_design_docs_bndd_0001_crawler_first_design_queued_nodes [EXTRACTED 1.00]
- **Stop And Persist Flow** — docs_design_docs_bndd_0001_crawler_first_design_janitor, docs_design_docs_bndd_0001_crawler_first_design_stop_policy, docs_design_docs_bndd_0001_crawler_first_design_graceful_shutdown, docs_design_docs_bndd_0001_crawler_first_design_postgres, docs_design_docs_bndd_0001_crawler_first_design_node_state [EXTRACTED 1.00]
- **Network Discovery State** — docs_design_docs_bndd_0001_crawler_first_design_getaddr, docs_design_docs_bndd_0001_crawler_first_design_addr_addrv2, docs_design_docs_bndd_0001_crawler_first_design_queued_nodes, docs_design_docs_bndd_0001_crawler_first_design_crawled_nodes [EXTRACTED 1.00]

## Communities (188 total, 31 thin omitted)

### Community 0 - "API Service"
Cohesion: 0.06
Nodes (69): agents_markdown_route_returns_static_guide(), docs_config_route_returns_scalar_ui_config(), openapi_route_returns_generated_spec(), TestkitResult, scalar_docs_route_returns_html(), agents_markdown_route_returns_static_guide(), docs_config_route_returns_scalar_ui_config(), openapi_keeps_pagination_parameters_targeted() (+61 more)

### Community 1 - "MMDB Enrichment"
Cohesion: 0.07
Nodes (47): MmdbEnrichmentConfig, Into, Path, PathBuf, Self, accepts_city_mmdb_as_country_compatible_dataset(), accepts_ip_location_db_database_types_case_insensitively(), AsnFixture (+39 more)

### Community 2 - "Crawler Runtime"
Cohesion: 0.09
Nodes (53): CrawlRunMetrics, capture_snapshot(), checkpoint_emitter_returns_error_when_checkpoint_write_fails(), checkpoint_emitter_writes_periodic_snapshots(), checkpoint_from_capture(), CheckpointEmitterContext, compute_connect_slots_in_use(), count_tcp_socket_state_in_contents() (+45 more)

### Community 3 - "Postgres Adapter"
Cohesion: 0.07
Nodes (41): UnavailableEnrichmentProvider, cjdns_endpoint_is_not_enrichment_eligible_even_with_ipv6_address(), CountNodesByAsnRow, CrawlEndpoint, CrawlNetwork, endpoint_from_ipv4_socket_addr_is_enrichment_eligible(), endpoint_from_ipv6_socket_addr_uses_bracketed_canonical_form(), into_persisted_preserves_raw_observation_and_enrichment_boundary() (+33 more)

### Community 4 - "Postgres Adapter"
Cohesion: 0.10
Nodes (57): AsnFixture, CountryCodeFixture, analytics_reader_last_run_aggregations_use_latest_finished_run(), analytics_reader_limits_asn_counts(), analytics_reader_lists_last_run_node_rows_for_dashboard_table(), analytics_reader_lists_runs_with_derived_percentages(), analytics_reader_returns_last_run_sybil_metrics_report(), analytics_reader_returns_run_detail_with_failure_and_network_breakdowns() (+49 more)

### Community 5 - "Peer Session"
Cohesion: 0.11
Nodes (65): addr_payload_two_entries(), addrv2_network(), bind_listener_or_skip(), BlockSummary, connect(), default_block_filename(), display_ip(), download_block_node() (+57 more)

### Community 6 - "Wire Protocol"
Cohesion: 0.09
Nodes (55): addr_payload_two_entries(), addrv2_entry_bytes(), addrv2_payload(), Block, decode_addr_empty_list(), decode_addr_truncated_entry_returns_error(), decode_addr_two_entries(), decode_addrv2_cjdns() (+47 more)

### Community 7 - "Crawler Runtime"
Cohesion: 0.08
Nodes (53): AddressFuture, C, Connect, acquire_connect_permit(), acquire_connect_permit_waits_until_slot_is_released(), base32_nopad_lower(), connect_once(), connect_once_returns_connect_failure() (+45 more)

### Community 8 - "Web Frontend"
Cohesion: 0.09
Nodes (35): countNodesByAsn(), CrawlRunsResponse, fetchRows(), getCrawlRun(), lastRunDistributionPath(), listCrawlRuns(), listLastRunAsnOrganizations(), listLastRunAsns() (+27 more)

### Community 9 - "API Service"
Cohesion: 0.07
Nodes (43): ApiRuntimeConfig, parse_allowed_origins(), parse_bind_addr(), parse_positive_u64_env(), parse_positive_usize_env(), parse_postgres_config(), parse_postgres_config_uses_defaults_and_max_connections_override(), parse_runtime_config() (+35 more)

### Community 10 - "Desktop App"
Cohesion: 0.10
Nodes (51): AppHandle, bind_listener_or_skip(), download_block(), download_block_command_writes_blk_record(), download_block_command_writes_to_explicit_output_path(), encode_addrv2_ipv4(), encode_single_headers_message(), get_block_summary() (+43 more)

### Community 11 - "Postgres Adapter"
Cohesion: 0.10
Nodes (31): analytics_reader_trait_supports_test_double_for_run_reads(), CrawlRunPhaseFilter, enrichment_provider_is_mock_friendly(), InMemoryCrawlerRepository, repository_trait_supports_test_double_for_observations_and_checkpoints(), RepositoryRuntimeMetrics, AsnNodeCountItem, CrawlRunDetail (+23 more)

### Community 12 - "Web Frontend"
Cohesion: 0.06
Nodes (32): analyticsLabel, App(), initialNavigationState(), LATEST_RUN_PHASE_FILTER, MAX_UI_LOG_EVENTS, prependLogEvent(), AppPage, AppPageGroupId (+24 more)

### Community 13 - "Postgres Adapter"
Cohesion: 0.12
Nodes (24): PostgresCrawlerRepository, AsnNodeCountItem, CrawlRunDetail, CrawlRunListItem, CrawlRunPhaseFilter, DateTime, LastRunAsnCountItem, LastRunAsnOrganizationCountItem (+16 more)

### Community 14 - "Crawler Runtime"
Cohesion: 0.15
Nodes (47): apply_visit_inserts_state_and_only_new_connectable_nodes(), apply_visit_keeps_processed_node_in_seen_set(), apply_visit_respects_max_tracked_nodes_limit(), apply_visit_skips_unreachable_exclusion_set(), apply_visit_to_state(), apply_visit_tracks_tor_nodes_when_proxy_is_configured(), apply_visit_with_empty_discoveries_does_not_touch_last_new_node_time(), build_persisted_observation_uses_not_applicable_for_non_routable_endpoint() (+39 more)

### Community 15 - "Web Frontend"
Cohesion: 0.09
Nodes (40): cloneRun(), cloneRunDetail(), countDemoNodesByAsn(), delay(), DEMO_ASN_ROWS, DEMO_LAST_RUN_ASN_ORGANIZATIONS, DEMO_LAST_RUN_ASNS, DEMO_LAST_RUN_COUNTRIES (+32 more)

### Community 16 - "Terraform Infra"
Cohesion: 0.05
Nodes (46): btc-network Directories, btc-network System User, Operational Packages, PostgreSQL Backup Directory, PostgreSQL Cloud Init, PostgreSQL Packages, sysctl Swappiness Baseline, Backend Outputs (+38 more)

### Community 17 - "Nodestatus"
Cohesion: 0.11
Nodes (27): config_rejects_zero_attempts(), item_uses_latest_row_and_newest_first_history(), NodeStatus, NodeStatusCheckConfig, NodeStatusChecker, NodeStatusError, NodeStatusHistoryItem, NodeStatusItem (+19 more)

### Community 18 - "Crawler App"
Cohesion: 0.12
Nodes (37): build_crawler_config(), build_crawler_config_applies_max_tracked_nodes_override(), build_crawler_config_disables_discovered_fanout_for_recovery(), build_enrichment_provider(), build_postgres_config(), Cli, cli_accepts_explicit_recovery_subcommand(), cli_accepts_status_check_subcommand() (+29 more)

### Community 19 - "Web Frontend"
Cohesion: 0.08
Nodes (36): AsnInsight, buildFlowArcPath(), buildPlaybackAnchors(), buildReplayNodeSeeds(), CrawlerLiveSignal(), CrawlerPulseButton(), CrawlerSignalPlayback, CrawlPulseSummary (+28 more)

### Community 20 - "Web Frontend"
Cohesion: 0.10
Nodes (34): buildHistoryCells(), classifyDisplayStatus(), combineHistoryStatus(), describeHistoryCell(), DisplayStatus, formatClockTime(), formatFullDateTime(), formatHistoryCellTime() (+26 more)

### Community 21 - "Crawler Runtime"
Cohesion: 0.11
Nodes (35): AsnNodeCountItem, crawl_phase_to_str(), crawl_run_list_item_derives_percentages_from_checkpoint(), CrawlRunCheckpointItem, CrawlRunDetail, CrawlRunListItem, FailureClassificationCount, LastRunAsnCountItem (+27 more)

### Community 22 - "Postgres Adapter"
Cohesion: 0.15
Nodes (36): count_nodes_by_asn(), get_crawl_run(), latest_run_id_sql(), latest_run_where_clause(), list_crawl_runs(), list_failure_classification_counts(), list_last_run_asn_organizations(), list_last_run_asns() (+28 more)

### Community 23 - "Peer Session"
Cohesion: 0.17
Nodes (23): async_handshake_returns_peer_version_and_enforces_order(), AsyncSession, bind_listener_or_skip(), handshake_replies_pong_when_ping_received(), handshake_returns_peer_version_and_enforces_order(), ping_rejects_short_pong_payload(), ping_returns_matching_nonce_and_replies_to_inbound_ping(), recv_raw_returns_raw_message() (+15 more)

### Community 24 - "Web Frontend"
Cohesion: 0.07
Nodes (16): RiskArticleWidget(), RiskArticleWidgetProps, riskArticleWidgets, SYBIL_BOUNDARIES, SYBIL_DASHBOARD, SYBIL_REFERENCES, SYBIL_SIGNALS, SybilSignal (+8 more)

### Community 25 - "Postgres Adapter"
Cohesion: 0.10
Nodes (32): apply_unreachable_node_updates(), load_unreachable_nodes(), record_unreachable_node(), recover_unreachable_node(), DateTime, PgPool, Postgres, Result (+24 more)

### Community 26 - "API Service"
Cohesion: 0.08
Nodes (27): list_last_run_countries(), Json, LastRunCountryCountItem, Query, Result, RowsResponse, State, LastRunDistributionQuery (+19 more)

### Community 27 - "Web Frontend"
Cohesion: 0.10
Nodes (31): clampRatio(), computeCountryVisualAnchor(), COMPUTED_WORLD_COUNTRY_ANCHORS, CountryGeoLayer, CountryNodeInput, createMeasurementPath(), ensureMeasurementSvg(), FALLBACK_WORLD_COUNTRY_VISUAL_ANCHORS (+23 more)

### Community 28 - "Testkit Fixtures"
Cohesion: 0.12
Nodes (25): CrawlRunCheckpointFixtureRow, CsvRow, database_url_replaces_only_database_name(), env_value_is_truthy(), env_var_is_truthy(), NodeObservationFixtureRow, read_csv_rows_trims_fields(), read_json_file_loads_expected_payload() (+17 more)

### Community 29 - "Desktop App"
Cohesion: 0.07
Nodes (31): Desktop Workflows, Native Command Boundary, Tauri Desktop Shell, React Root Mount, API Client Boundary, Demo Mode, Primary Web Frontend, Production Deploy (+23 more)

### Community 30 - "Postgres Adapter"
Cohesion: 0.13
Nodes (19): AppliedMigration, MigrationReport, DateTime, String, Utc, Vec, PostgresMigrationError, PostgresMigrationRunner (+11 more)

### Community 31 - "API Service"
Cohesion: 0.10
Nodes (25): I32CountDbRow, I32DistributionColumn, query_run_i32_distribution(), map_postgres_err(), Error, get_run_checkpoint(), list_runs(), row_to_checkpoint() (+17 more)

### Community 32 - "Desktop App"
Cohesion: 0.13
Nodes (21): BlockDownloadResponse, BlockSummaryResponse, ConnectionRequest, HandshakeResponse, last_block_height_progress_response_maps_shared_progress(), LastBlockHeightProgressPhaseResponse, LastBlockHeightProgressResponse, LastBlockHeightResponse (+13 more)

### Community 33 - "Testkit Fixtures"
Cohesion: 0.16
Nodes (18): AsRef, drop_database(), FixtureRouterApp, FixtureScenario, insert_node_observations_csv(), insert_run_checkpoints_csv(), read_csv_rows(), read_json_file() (+10 more)

### Community 34 - "Crawler Runtime"
Cohesion: 0.22
Nodes (10): CrawlRunCheckpoint, PersistedNodeObservation, BlockingPeriodicCheckpointRepository, FlakyCheckpointRepository, NoopCrawlerRepository, RepositoryFuture, Result, Vec (+2 more)

### Community 35 - "Crawler Runtime"
Cohesion: 0.14
Nodes (24): FailureClassification, CrawlState, QueuedNode, HashSet, Instant, Self, String, abort_and_drain_retry_tasks() (+16 more)

### Community 36 - "Crawler Runtime"
Cohesion: 0.13
Nodes (21): abort_remaining_workers(), AbortOnDropHandle, AbortOnDropHandle<T>, CrawlTaskSet, drain_workers_with_grace_period(), InFlightGuard, record_failure(), Arc (+13 more)

### Community 37 - "Web Frontend"
Cohesion: 0.09
Nodes (19): AsnNodeCountItem, BlockDownloadRequest, BlockDownloadResult, BlockSummary, ConnectionRequest, CrawlRunCheckpointItem, FailureClassificationCount, HandshakeResult (+11 more)

### Community 38 - "Wire Protocol"
Cohesion: 0.15
Nodes (26): Block, build_frame(), build_header(), decode_header(), net_addr_bytes(), payload_checksum(), read_message(), read_message_async() (+18 more)

### Community 39 - "Postgres Adapter"
Cohesion: 0.19
Nodes (26): add_concentration_signals(), add_uniformity_signals(), get_last_run_sybil_metrics(), hhi(), push_share_signal(), push_uniformity_signal(), query_asn_sybil_clusters(), query_fingerprint_uniformity() (+18 more)

### Community 40 - "Desktop App"
Cohesion: 0.09
Nodes (28): Android xxhdpi Round Launcher Icon, Android xxxhdpi Launcher Foreground Asset, Android xxxhdpi Launcher Icon, Android xxxhdpi Round Launcher Icon, Bitcoin Inspired Glyph, Black Gold Retro Palette, btc-network Desktop Icon Design, Desktop Icon PNG (+20 more)

### Community 41 - "API Service"
Cohesion: 0.15
Nodes (16): docs_config_defaults_to_package_version(), docs_config_modify_updates_openapi_metadata(), docs_config_response_uses_public_base_url(), DocsConfig, DocsUiConfigResponse, join_url(), parse_non_empty_env(), parse_optional_url_env() (+8 more)

### Community 42 - "API Service"
Cohesion: 0.14
Nodes (21): ApiError, CrawlRunsResponse, ErrorBody, ErrorResponse, PageResponse, PageTokenQuery, PaginationQuery, parse_limit() (+13 more)

### Community 43 - "Postgres Adapter"
Cohesion: 0.17
Nodes (21): crawl_phase_sql_value(), CrawlPhase, abort_and_drain_retry_tasks(), CheckpointWriteContext, Crawler, AtomicU64, Box, DateTime (+13 more)

### Community 44 - "Web Frontend"
Cohesion: 0.08
Nodes (25): compilerOptions, allowImportingTsExtensions, baseUrl, isolatedModules, jsx, lib, module, moduleResolution (+17 more)

### Community 45 - "Desktop App"
Cohesion: 0.08
Nodes (25): Standard App Icon 128x128@2x, Standard App Icon 128x128, Standard App Icon 32x32, Standard App Icon 64x64, Android HDPI Launcher Icon, Android HDPI Launcher Foreground, Android HDPI Round Launcher Icon, Android MDPI Launcher Icon (+17 more)

### Community 46 - "Web Frontend"
Cohesion: 0.08
Nodes (22): mockCountNodesByAsn, mockDownloadBlock, mockGetAddr, { mockGetAgentsGuideMarkdown, mockGetDocsUiConfig, mockGetOpenApiDocument }, mockGetBlock, mockGetCrawlRun, mockGetLastBlockHeight, mockGetRecentEvents (+14 more)

### Community 47 - "Crawler Design"
Cohesion: 0.09
Nodes (24): Addr and AddrV2, BTC Network, BTC Node, Crawler Concurrency Limit, Crawl Diff Algorithm, Crawled Nodes HashMap, Crawler, Crawler Execution (+16 more)

### Community 48 - "Wire Protocol"
Cohesion: 0.10
Nodes (4): AddrV2Addr, AddrV2Entry, Ipv4Addr, Ipv6Addr

### Community 49 - "Web Frontend"
Cohesion: 0.10
Nodes (21): dependencies, class-variance-authority, lucide-react, react-globe.gl, recharts, @scalar/api-reference-react, tailwind-merge, tailwindcss (+13 more)

### Community 50 - "Web Frontend"
Cohesion: 0.10
Nodes (21): Crawler Visible Evidence, Identity Concentration Article, Identity Inflation, Sybil Risk Widgets, Agent API Guide, API Caching Rules, Cheap API Workflow, OpenAPI Source of Truth (+13 more)

### Community 51 - "Postgres Adapter"
Cohesion: 0.14
Nodes (12): PostgresConfigError, PostgresConnectionConfig, Default, Display, Error, Formatter, Into, Option (+4 more)

### Community 52 - "Desktop App"
Cohesion: 0.10
Nodes (19): app, windows, build, beforeBuildCommand, beforeDevCommand, devUrl, frontendDist, bundle (+11 more)

### Community 53 - "Web Frontend"
Cohesion: 0.11
Nodes (19): devDependencies, jsdom, @testing-library/react, @types/node, @types/react, @types/react-dom, typescript, vite (+11 more)

### Community 54 - "Web Frontend"
Cohesion: 0.13
Nodes (7): AgentGuidePage(), { mockGetAgentsGuideMarkdown }, ApiPage(), ApiPageProps, ApiPanel, formatDuration(), ScalarApiReference

### Community 55 - "API Service"
Cohesion: 0.12
Nodes (13): get_crawl_run(), CrawlRunDetail, Json, Path, Result, State, String, list_crawl_runs() (+5 more)

### Community 56 - "Desktop App"
Cohesion: 0.11
Nodes (17): description, identifier, permissions, remote, urls, $schema, windows, * (+9 more)

### Community 57 - "Web Frontend"
Cohesion: 0.25
Nodes (14): getAgentsGuideMarkdown(), getAgentsGuideUrl(), getDocsUiConfig(), getOpenApiDocument(), isOpenApiServer(), normalizeBaseServerUrl(), OpenApiDocument, resolveApiAssetUrl() (+6 more)

### Community 58 - "Crawler Runtime"
Cohesion: 0.12
Nodes (17): Vec, StartCrawlRequest, CrawlerConfig, NodeVisitFailure, Default, ErrorKind, Option, MockProcessor (+9 more)

### Community 59 - "API Service"
Cohesion: 0.17
Nodes (15): decode_page_token(), encode_page_token(), hex_decode(), hex_encode(), hex_value(), invalid_page_token(), list_last_run_nodes(), Json (+7 more)

### Community 60 - "Web Frontend"
Cohesion: 0.16
Nodes (12): AsnHorizontalBarChart(), CountryInteractiveBarChart(), formatCount(), formatHeightLabel(), LastRunDashboard, LastRunDashboardProps, LastRunSidebarCharts, LastRunSidebarChartsProps (+4 more)

### Community 61 - "Wire Protocol"
Cohesion: 0.22
Nodes (14): addr_payload_two_entries(), addrv2_entry_bytes(), addrv2_payload(), Block, build_frame(), InventoryType, message_from_addr_raw_yields_entries(), message_from_addrv2_raw_yields_decoded_entries() (+6 more)

### Community 62 - "API Service"
Cohesion: 0.21
Nodes (14): count_nodes_by_asn(), HistoricalAsnsQuery, parse_rfc3339(), parse_window(), AsnNodeCountItem, DateTime, Json, Option (+6 more)

### Community 63 - "Wire Protocol"
Cohesion: 0.17
Nodes (7): InputPubkeyExposure, looks_der_signature_with_sighash(), looks_pubkey(), OutPoint, parse_push_only_script(), ScriptSigType, TxIn

### Community 64 - "Web Frontend"
Cohesion: 0.21
Nodes (12): buildGlobeCountries(), clamp(), CountryGlobe(), CountryGlobePlayback, CountryGlobeProps, countryNodeMarkerSvg(), CountryShortcut(), formatCount() (+4 more)

### Community 65 - "Web Frontend"
Cohesion: 0.19
Nodes (14): identityConcentrationArticle, parseRiskArticleMarkdown(), parseStatus(), parseWidgetProps(), requiredFrontmatter(), RiskArticleBlock, RiskArticleDocument, RiskArticleMetadata (+6 more)

### Community 66 - "Web Frontend"
Cohesion: 0.17
Nodes (7): formatPhase(), LATEST_RUN_PHASE_FILTER, NETWORK_ANALYTICS_LIVE_POLL_INTERVAL_MS, NetworkAnalyticsPage(), NetworkAnalyticsPageProps, NetworkAnalyticsPanel, summarizeStatusRows()

### Community 67 - "Crawler Runtime"
Cohesion: 0.18
Nodes (13): run_observation_writer(), split_persisted_records_into_writes(), CrawlerStats, NodeState, NodeVisit, PersistedNodeRecord, AtomicUsize, Duration (+5 more)

### Community 68 - "API Service"
Cohesion: 0.21
Nodes (14): API App, API Environment, Crawler Compose Profiles, Crawler Local Development, Crawler Runtime Tuning, Migrations And Data Inspection, Network Pressure Troubleshooting, Peer Reliability Assumptions (+6 more)

### Community 69 - "API Service"
Cohesion: 0.29
Nodes (11): build_configured_router(), build_router(), build_router_with_config(), cors_allows_configured_origin_and_omits_disallowed_origin(), Arc, Router, Self, TestkitResult (+3 more)

### Community 70 - "Storage Benchmark"
Cohesion: 0.14
Nodes (14): Append Only Storage Split, Crawler Analytics Reader, Crawler Repository, Postgres Migration Runner, PostgreSQL Storage Adapter, BNDD-0002 Benchmark Kit, Monthly Partitioning, TimescaleDB Hypercore Path (+6 more)

### Community 71 - "Desktop App"
Cohesion: 0.15
Nodes (13): properties, Identifier, default, description, type, description, oneOf, type (+5 more)

### Community 72 - "Desktop App"
Cohesion: 0.15
Nodes (13): definitions, Number, PermissionEntry, Target, Value, anyOf, description, anyOf (+5 more)

### Community 73 - "Desktop App"
Cohesion: 0.15
Nodes (13): properties, Identifier, default, description, type, description, oneOf, type (+5 more)

### Community 74 - "Desktop App"
Cohesion: 0.15
Nodes (13): definitions, Number, PermissionEntry, Target, Value, anyOf, description, anyOf (+5 more)

### Community 75 - "Web Frontend"
Cohesion: 0.15
Nodes (12): aliases, components, utils, iconLibrary, rsc, $schema, style, tailwind (+4 more)

### Community 76 - "Postgres Adapter"
Cohesion: 0.23
Nodes (13): AsnCountDbRow, count_nodes_by_asn_limited(), CountNodesByAsnDbRow, LastRunContextDbRow, LastRunNodeSummaryDbRow, list_last_run_nodes(), query_count_nodes_by_asn_window(), AsnNodeCountItem (+5 more)

### Community 77 - "Crawler Runtime"
Cohesion: 0.36
Nodes (9): cancelling_run_aborts_periodic_checkpoint_task(), exhausted_retries_write_unreachable_update(), failed_visit(), max_runtime_reason_is_persisted_as_stop_reason(), public_endpoint(), Self, run_with_request_returns_error_when_periodic_checkpointing_fails(), static_visit() (+1 more)

### Community 78 - "Storage Benchmark"
Cohesion: 0.18
Nodes (13): ClickHouse benchmark service, Persistent benchmark volumes, TimescaleDB benchmark service, Small ClickHouse q1-q7 query suite, 154ms total timing, q1 hourly handshakes by network type last 7d, q2 top 10 ASNs last 24h, q3 latest version adoption, q4 daily new endpoints (+5 more)

### Community 79 - "API Service"
Cohesion: 0.30
Nodes (11): agents_markdown(), ApiDoc, build_api_router(), docs_ui_config(), openapi_document(), openapi_spec(), router(), Json (+3 more)

### Community 80 - "Desktop App"
Cohesion: 0.17
Nodes (11): devDependencies, @tauri-apps/cli, license, name, private, scripts, build, dev (+3 more)

### Community 81 - "Desktop App"
Cohesion: 0.17
Nodes (12): $ref, array, null, description, items, type, uniqueItems, description (+4 more)

### Community 82 - "Desktop App"
Cohesion: 0.17
Nodes (12): $ref, array, null, description, items, type, uniqueItems, description (+4 more)

### Community 83 - "Web Frontend"
Cohesion: 0.21
Nodes (5): CrawlerRunsPage(), CrawlerRunsPageProps, CrawlerRunsPanel, formatTimestamp(), phaseBadgeVariant()

### Community 84 - "Wire Protocol"
Cohesion: 0.29
Nodes (4): message_from_verack_raw(), From, Self, Services

### Community 85 - "GitHub Workflow"
Cohesion: 0.18
Nodes (11): Extra Exports, Extraction Prompt, GitHub Clone And Merge, Query Expansion, Traversal Modes, Transcribe Media, Existing Graph Fast Path, Graph Outputs (+3 more)

### Community 86 - "Web Frontend"
Cohesion: 0.18
Nodes (10): license, name, private, scripts, build, dev, preview, test (+2 more)

### Community 87 - "Web Frontend"
Cohesion: 0.24
Nodes (7): LastBlockHeightProgress, LastBlockHeightResult, buildChainHeightViewState(), ChainHeightViewState, describeChainHeightPhase(), HeadersPage(), HeadersPageProps

### Community 88 - "Postgres Adapter"
Cohesion: 0.24
Nodes (4): bundled_migrations(), Vec, Migration, Self

### Community 89 - "Crawler Runtime"
Cohesion: 0.35
Nodes (8): FailingNodeProcessor, Future, NodeVisitResult, Output, Pin, Send, StaticNodeProcessor, NodeProcessor

### Community 90 - "Wire Protocol"
Cohesion: 0.25
Nodes (9): AddrEntry, be256_to_decimal_string(), block_header_target_from_bits_genesis_pow_limit(), compact_target_from_bits(), NetAddr, IpAddr, Option, String (+1 more)

### Community 91 - "Unreachable Recovery"
Cohesion: 0.22
Nodes (11): BNDD-0009 Outbound Connection Admission Control, Delayed Retry Requeueing, Max In Flight Connects, Outbound Connect Pressure, Runtime Pressure Telemetry, BNDD-0009 Rollout Plan, BNDD-0012 Unreachable Node Exclusion And Recovery, Failed Connect Cost Rationale (+3 more)

### Community 92 - "GitHub Workflow"
Cohesion: 0.22
Nodes (10): Pull Request Template, Build And Test Job, CI/CD Workflow, Dependency Security Job, Deploy Web Job, PR Title Validation Job, Agent Safety Defaults, Verification (+2 more)

### Community 93 - "Desktop App"
Cohesion: 0.20
Nodes (10): type, webviews, windows, items, description, items, type, description (+2 more)

### Community 94 - "Desktop App"
Cohesion: 0.20
Nodes (10): type, webviews, windows, items, description, items, type, description (+2 more)

### Community 95 - "Wire Protocol"
Cohesion: 0.24
Nodes (6): block_header_difficulty_genesis_is_one(), block_header_difficulty_known_bits_sample(), Formatter, Result, Transaction, Debug

### Community 96 - "Tests"
Cohesion: 0.40
Nodes (7): append_result(), main(), print_header(), print_summary(), run_rust_package(), run_web_tests(), test_summary.sh script

### Community 97 - "Make Cargo Commands"
Cohesion: 0.25
Nodes (9): Make And Cargo Commands, Context Rule, Git Workflow Rule, Performance And Scale Rule, Project Summary, Repository Agent Guidance, btc-network, Development Commands (+1 more)

### Community 98 - "API Service"
Cohesion: 0.25
Nodes (9): OpenAPI Docs Config, Read-Only Endpoints, API Agent Guide, Caching Guidance, Cheap API Workflow, OpenAPI Source Of Truth, Pagination And Limits, Sybil-Oriented Signals (+1 more)

### Community 99 - "API Service"
Cohesion: 0.28
Nodes (7): list_last_run_asn_organizations(), Json, LastRunAsnOrganizationCountItem, Query, Result, RowsResponse, State

### Community 100 - "API Service"
Cohesion: 0.28
Nodes (7): list_last_run_asns(), Json, LastRunAsnCountItem, Query, Result, RowsResponse, State

### Community 101 - "API Service"
Cohesion: 0.28
Nodes (7): list_last_run_protocol_versions(), Json, LastRunProtocolVersionCountItem, Query, Result, RowsResponse, State

### Community 102 - "API Service"
Cohesion: 0.28
Nodes (7): list_last_run_services(), Json, LastRunServicesCountItem, Query, Result, RowsResponse, State

### Community 103 - "API Service"
Cohesion: 0.28
Nodes (7): get_last_run_sybil_metrics(), Json, Query, Result, State, String, BTreeMap

### Community 104 - "API Service"
Cohesion: 0.28
Nodes (7): list_last_run_user_agents(), Json, LastRunUserAgentCountItem, Query, Result, RowsResponse, State

### Community 105 - "Desktop App"
Cohesion: 0.22
Nodes (9): description, properties, required, type, CapabilityRemote, urls, urls, description (+1 more)

### Community 106 - "Desktop App"
Cohesion: 0.22
Nodes (9): description, properties, required, type, CapabilityRemote, urls, urls, description (+1 more)

### Community 107 - "Web Frontend"
Cohesion: 0.25
Nodes (7): react, ChartConfig, ChartContext, ChartTooltip, ChartTooltipContent(), useChart(), react

### Community 108 - "Web Frontend"
Cohesion: 0.25
Nodes (7): comparePeerAddresses(), PAGE_SIZE_OPTIONS, PeerAddressTable(), PeerAddressTableProps, SortColumn, SortDirection, SortHeaderProps

### Community 109 - "AWS Deployment"
Cohesion: 0.25
Nodes (9): BNDD-0003 Web And Future API Deployment Strategy, Cloudflare Pages Phase 1, Defer Stateful Backend, Future Rust API VM, AWS Split VM Topology, BNDD-0011 AWS Split VM Deployment Strategy, Private PostgreSQL VM Boundary, Terraform Remote State (+1 more)

### Community 110 - "AWS Deployment"
Cohesion: 0.22
Nodes (9): BNDD-0005 Durable Crawler Runtime And Analytics Persistence, ClickHouse Crawler Persistence, Crawler Run Checkpoints, IP Enrichment Provider, Shared Crawler Repository Boundary, Single Active Run State Machine, Streaming Writer Pipeline, BNDD-0005 Rollout Plan (+1 more)

### Community 111 - "Scripts"
Cohesion: 0.44
Nodes (8): append_result(), main(), maybe_cleanup_logs(), print_failure_excerpt(), print_summary(), run_step(), security_summary.sh script, skip_step()

### Community 112 - "Address Discovery Flow"
Cohesion: 0.25
Nodes (8): Address Discovery Flow, Handshake Flow, Maintenance Rule, Claude Guidance, Current Implementation State, Protocol Rules, Task Entrypoints, Current Capabilities

### Community 113 - "API Service"
Cohesion: 0.36
Nodes (6): list_node_status(), Json, NodeStatusItem, Result, State, Vec

### Community 114 - "Crawler App"
Cohesion: 0.25
Nodes (8): Typical Local Flow, Frontend Rules, Common Change Paths, Contributing Guide, Layer Selection, PostgreSQL Migrations, Contributing Verification, Where Things Live

### Community 115 - "Web Frontend"
Cohesion: 0.29
Nodes (4): AddrResult, PingResult, PeerToolsPage(), PeerToolsPageProps

### Community 116 - "Module Split"
Cohesion: 0.33
Nodes (7): Module Split, Separation Of Concerns Rule, Two-Layer Message Pipeline, Block Fetch Flow, Message Decode Status, Non-Negotiable Boundaries, Layered Architecture

### Community 118 - "Wire Protocol"
Cohesion: 0.43
Nodes (3): OutputPubkeyExposure, ScriptType, TxOut

### Community 119 - "PostgreSQL Backend"
Cohesion: 0.29
Nodes (7): Benchmark Timings, ClickHouse Benchmark Advantage, Append First PostgreSQL Schema, BNDD-0007 PostgreSQL Default Backend, PostgreSQL Default Backend, SQLx PgPool Adapter, BNDD-0007 Rollout Plan

### Community 120 - "Storage Benchmark"
Cohesion: 0.43
Nodes (4): run_timed(), run-benchmark.sh script, wait_for_clickhouse(), wait_for_timescaledb()

### Community 121 - "Desktop App"
Cohesion: 0.33
Nodes (6): description, required, type, Capability, identifier, permissions

### Community 122 - "Desktop App"
Cohesion: 0.33
Nodes (6): description, required, type, Capability, identifier, permissions

### Community 123 - "Desktop App"
Cohesion: 0.33
Nodes (6): Apple Touch Icon, 128x128 Favicon, 64x64 Favicon, 512x512 App Icon, btc-network Desktop Icon, Retro Black and Gold Bitcoin-Inspired Icon

### Community 125 - "Compose Services"
Cohesion: 0.47
Nodes (6): API Service, Crawler Service, Crawler Status Service, Postgres Migration Service, Postgres Service, Tor Service

### Community 126 - "Agent Observability"
Cohesion: 0.33
Nodes (6): BNDD-0004 Agent Runtime Observability Experiment, Local OTEL Langfuse Stack, Observability Rejection Rationale, Langfuse Compose Stack, OTEL Collector Pipeline, Observability Archive

### Community 127 - "AWS Deployment"
Cohesion: 0.33
Nodes (6): BNDD-0006 Public Crawler Analytics UI And API Contract, HTTP Analytics Boundary, Network Analytics UI, Public Read Only Analytics API, BNDD-0006 Rollout Plan, Cloudflare Edge API

### Community 128 - "Graphify Tooling"
Cohesion: 0.40
Nodes (5): Add URL, Watch Folder, Commit Hook, Cluster Only, Incremental Update

### Community 129 - "Desktop App"
Cohesion: 0.40
Nodes (4): anyOf, description, $schema, title

### Community 130 - "Desktop App"
Cohesion: 0.40
Nodes (4): anyOf, description, $schema, title

### Community 131 - "Desktop App"
Cohesion: 0.60
Nodes (3): Into, Self, String

### Community 132 - "Web Frontend"
Cohesion: 0.60
Nodes (4): dotVariants, Status(), StatusProps, statusVariants

### Community 133 - "Wire Protocol"
Cohesion: 0.80
Nodes (4): build_getdata_block_payload(), build_getheaders_payload(), Vec, write_varint()

### Community 134 - "Storage Benchmark"
Cohesion: 0.50
Nodes (5): Large ClickHouse q1-q7 query suite, 547ms total timing, Large TimescaleDB q1-q7 query suite, 17646ms total timing, TimescaleDB q3 and q7 slow-point queries at large scale, ClickHouse lower query latency across benchmark scales, Large monthly benchmark run: 5000000 observations, 500000 endpoints, 60 days

### Community 135 - "Crawler Recovery"
Cohesion: 0.40
Nodes (5): Maintainability And Cost Rationale, BNDD-0008 Minimal Durable Crawler Recovery State, Crawler Run Recovery Points Deprecated, Fresh Start Rerun Recovery, BNDD-0008 Execution History

### Community 136 - "Desktop App"
Cohesion: 0.50
Nodes (4): default, description, type, local

### Community 137 - "Desktop App"
Cohesion: 0.50
Nodes (4): default, description, type, local

### Community 138 - "Web Frontend"
Cohesion: 0.67
Nodes (3): Badge(), BadgeProps, badgeVariants

### Community 139 - "Web Frontend"
Cohesion: 0.50
Nodes (3): Button, ButtonProps, buttonVariants

### Community 140 - "Tor Reachability"
Cohesion: 0.50
Nodes (4): BNDD-0010 Optional Tor Reachability Layer, Onion Endpoint Classification, Optional Tor Reachability Layer, Tor SOCKS5 Boundary

### Community 147 - "Storage Benchmark"
Cohesion: 0.67
Nodes (3): Small ClickHouse database size: 6.09 MiB, Large ClickHouse database size: 112.47 MiB, Benchmark scaling curve across presets

### Community 148 - "Storage Benchmark"
Cohesion: 1.00
Nodes (3): Medium ClickHouse q1-q7 query suite, 277ms total timing, Medium TimescaleDB q1-q7 query suite, 3153ms total timing, Medium monthly benchmark run: 1000000 observations, 100000 endpoints, 30 days

### Community 149 - "Storage Benchmark"
Cohesion: 0.67
Nodes (3): Latest State Queries, TimescaleDB Query Latency Profile, TimescaleDB Query Results

## Knowledge Gaps
- **500 isolated node(s):** `ApiDoc`, `name`, `version`, `private`, `license` (+495 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **31 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Message` connect `Wire Protocol` to `Peer Session`, `Wire Protocol`, `Crawler Runtime`, `Desktop App`, `Wire Protocol`, `Peer Session`, `Wire Protocol`, `Wire Protocol`?**
  _High betweenness centrality (0.051) - this node is a cross-community bridge._
- **Why does `Services` connect `Wire Protocol` to `Crawler Runtime`, `Wire Protocol`, `Crawler Runtime`, `Wire Protocol`, `API Service`, `Wire Protocol`?**
  _High betweenness centrality (0.050) - this node is a cross-community bridge._
- **Why does `CrawlerRepositoryError` connect `Postgres Adapter` to `Crawler Runtime`, `Crawler Runtime`, `Crawler Runtime`, `Crawler Runtime`, `Postgres Adapter`, `API Service`, `Postgres Adapter`, `Postgres Adapter`, `Postgres Adapter`, `Postgres Adapter`, `Postgres Adapter`, `API Service`?**
  _High betweenness centrality (0.047) - this node is a cross-community bridge._
- **Are the 45 inferred relationships involving `request()` (e.g. with `agents_markdown_route_returns_static_guide()` and `docs_config_route_returns_scalar_ui_config()`) actually correct?**
  _`request()` has 45 INFERRED edges - model-reasoned connections that need verification._
- **What connects `ApiDoc`, `name`, `version` to the rest of the system?**
  _500 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `API Service` be split into smaller, more focused modules?**
  _Cohesion score 0.06139240506329114 - nodes in this community are weakly interconnected._
- **Should `MMDB Enrichment` be split into smaller, more focused modules?**
  _Cohesion score 0.07163561076604555 - nodes in this community are weakly interconnected._