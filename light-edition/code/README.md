# Code listings — *AI Agents in Cybersecurity* (Light Edition)

Every code block printed in the 2025 edition (EPUB build of 19 Dec 2025) has been moved here verbatim, organised by the chapter or appendix where it appeared. The light-edition text keeps a short excerpt of each listing that sits in a retained section, followed by a `Full listing:` reference to the file below.

- Listings: **219**  
- Total lines: **8,185**  
- Referenced from the light text: **91** (the rest come from sections or appendices omitted in the light edition)

Notes:

- Code is reproduced exactly as published; it has not been re-tested, linted or completed. Several listings in the published book were themselves abridged and point to Appendix J / `github.com/ai-agents-cybersecurity/complete` for the full version; those notes are preserved.
- File names are derived from the first class/function name in the listing, otherwise from the section title. Language/extension was inferred (the EPUB carried no language tags) — check before running.
- In Appendices A and E, six published code blocks contained stray Markdown fences (e.g. ```` ```bash ````) and a heading printed inside the code box. They have been split at those fences into 12 files; the content is otherwise unchanged.

| File | Section | Lang | Lines | In light text |
|---|---|---|---:|:---:|
| **Front matter (Reader navigation)** | | | | |
| [`front/01_chapter_dependency_graph.txt`](front/01_chapter_dependency_graph.txt) | Chapter Dependency Graph | text | 29 | — |
| **Chapter 1** | | | | |
| [`ch01/01_security_incident_agent.py`](ch01/01_security_incident_agent.py) | The SPAR Lifecycle: How AI and Humans Work Together | python | 30 | yes |
| [`ch01/02_banksoc_agent.py`](ch01/02_banksoc_agent.py) | Case Study 1: Global Bank Transforms SOC with AI Agents | python | 25 | — |
| [`ch01/03_healthcare_zero_trust_agent.py`](ch01/03_healthcare_zero_trust_agent.py) | Case Study 3: Healthcare System Protects Patient Data with Zero Trust AI | python | 24 | — |
| [`ch01/04_why_explainable_ai_xai_is_non_negotiable.txt`](ch01/04_why_explainable_ai_xai_is_non_negotiable.txt) | Why Explainable AI (XAI) is Non-Negotiable in Security | text | 1 | — |
| [`ch01/05_explainable_security_agent.py`](ch01/05_explainable_security_agent.py) | Building Confidence Through Transparency | python | 17 | — |
| **Chapter 2** | | | | |
| [`ch02/01_threat_analysis_agent.py`](ch02/01_threat_analysis_agent.py) | Understanding Your Agent’s “Nervous System” | python | 21 | yes |
| [`ch02/02_secure_tool_executor.py`](ch02/02_secure_tool_executor.py) | Understanding Your Agent’s “Nervous System” | python | 24 | yes |
| [`ch02/03_reflection_engine.py`](ch02/03_reflection_engine.py) | Understanding Your Agent’s “Nervous System” | python | 23 | yes |
| [`ch02/04_the_three_pillars_of_trustworthy_ai.txt`](ch02/04_the_three_pillars_of_trustworthy_ai.txt) | The Three Pillars of Trustworthy AI | text | 12 | yes |
| [`ch02/05_the_three_pillars_of_trustworthy_ai.json`](ch02/05_the_three_pillars_of_trustworthy_ai.json) | The Three Pillars of Trustworthy AI | json | 20 | yes |
| [`ch02/06_the_three_pillars_of_trustworthy_ai.txt`](ch02/06_the_three_pillars_of_trustworthy_ai.txt) | The Three Pillars of Trustworthy AI | text | 21 | yes |
| [`ch02/07_contextual_sensor.py`](ch02/07_contextual_sensor.py) | Sense: Building Situational Awareness | python | 20 | yes |
| [`ch02/08_threat_response_planner.py`](ch02/08_threat_response_planner.py) | Plan: Strategic Reasoning Under Pressure | python | 28 | yes |
| [`ch02/09_safe_action_executor.py`](ch02/09_safe_action_executor.py) | Act: Precise Execution with Safeguards | python | 27 | yes |
| [`ch02/10_reflection_engine.py`](ch02/10_reflection_engine.py) | Reflect: Continuous Learning and Improvement | python | 23 | yes |
| [`ch02/11_oversight_controller.py`](ch02/11_oversight_controller.py) | Practical Implementation: The Graduated Response System | python | 17 | yes |
| [`ch02/12_threat_detection_agent.py`](ch02/12_threat_detection_agent.py) | The Security Operations “Dream Team” | python | 17 | yes |
| [`ch02/13_incident_response_agent.py`](ch02/13_incident_response_agent.py) | The Security Operations “Dream Team” | python | 14 | yes |
| [`ch02/14_threat_intelligence_agent.py`](ch02/14_threat_intelligence_agent.py) | The Security Operations “Dream Team” | python | 11 | yes |
| [`ch02/15_oversight_agent.py`](ch02/15_oversight_agent.py) | The Security Operations “Dream Team” | python | 14 | yes |
| [`ch02/16_create_investigation_workflow.py`](ch02/16_create_investigation_workflow.py) | The Framework Landscape: A Practical Comparison | python | 21 | — |
| [`ch02/17_analyze_threat_collaboratively.py`](ch02/17_analyze_threat_collaboratively.py) | The Framework Landscape: A Practical Comparison | python | 22 | — |
| [`ch02/18_the_framework_landscape_a_practical_comp.py`](ch02/18_the_framework_landscape_a_practical_comp.py) | The Framework Landscape: A Practical Comparison | python | 33 | — |
| [`ch02/19_project_overview_brute_force_detection_a.sh`](ch02/19_project_overview_brute_force_detection_a.sh) | Project Overview: Brute Force Detection Agent | bash | 1 | — |
| [`ch02/20_brute_force_detector.py`](ch02/20_brute_force_detector.py) | Complete Working Example | python | 41 | — |
| [`ch02/21_testing_your_agent.sh`](ch02/21_testing_your_agent.sh) | Testing Your Agent | bash | 1 | — |
| [`ch02/22_testing_your_agent.txt`](ch02/22_testing_your_agent.txt) | Testing Your Agent | text | 25 | — |
| [`ch02/23_enhance_with_geolocation.py`](ch02/23_enhance_with_geolocation.py) | Enhancement Exercises | python | 4 | — |
| [`ch02/24_ml_anomaly_detection.py`](ch02/24_ml_anomaly_detection.py) | Enhancement Exercises | python | 6 | — |
| [`ch02/25_check_threat_intelligence.py`](ch02/25_check_threat_intelligence.py) | Enhancement Exercises | python | 4 | — |
| [`ch02/26_agent_coordinator.py`](ch02/26_agent_coordinator.py) | The Coordination Challenge: When Agents Must Work Together | python | 22 | — |
| [`ch02/27_resource_manager.py`](ch02/27_resource_manager.py) | The Coordination Challenge: When Agents Must Work Together | python | 17 | — |
| [`ch02/28_emergent_behavior_monitor.py`](ch02/28_emergent_behavior_monitor.py) | The Coordination Challenge: When Agents Must Work Together | python | 17 | — |
| [`ch02/29_production_agent.py`](ch02/29_production_agent.py) | The Production Hardening Checklist | python | 38 | — |
| [`ch02/30_resilient_agent.py`](ch02/30_resilient_agent.py) | The Production Hardening Checklist | python | 26 | — |
| [`ch02/31_secure_agent.py`](ch02/31_secure_agent.py) | The Production Hardening Checklist | python | 22 | — |
| [`ch02/32_agent_metrics_collector.py`](ch02/32_agent_metrics_collector.py) | Implementing Measurement Frameworks | python | 48 | — |
| [`ch02/33_use_case_validator.py`](ch02/33_use_case_validator.py) | The “AI Washing” Trap | python | 11 | yes |
| [`ch02/34_explainable_agent.py`](ch02/34_explainable_agent.py) | The “Black Box” Problem | python | 19 | yes |
| [`ch02/35_boundary_enforcer.py`](ch02/35_boundary_enforcer.py) | The “Scope Creep” Challenge | python | 16 | yes |
| [`ch02/36_log_parser_agent.py`](ch02/36_log_parser_agent.py) | Exercise 2: Build a Log Parser Agent | python | 17 | — |
| [`ch02/37_security_circuit_breaker.py`](ch02/37_security_circuit_breaker.py) | Exercise 4: Circuit Breaker Design | python | 12 | — |
| **Chapter 3** | | | | |
| [`ch03/01_reactive_security_agent.py`](ch03/01_reactive_security_agent.py) | Reactive Agents: The Lightning-Fast Responders | python | 39 | yes |
| [`ch03/02_threat_context.py`](ch03/02_threat_context.py) | Deliberative Agents: The Strategic Planners | python | 70 | yes |
| [`ch03/03_response_mode.py`](ch03/03_response_mode.py) | Hybrid Agents: The Best of Both Worlds | python | 93 | yes |
| [`ch03/04_step_1_environment_setup_5_minutes.sh`](ch03/04_step_1_environment_setup_5_minutes.sh) | Step 1: Environment Setup (5 minutes) | bash | 10 | — |
| [`ch03/05_security_event.py`](ch03/05_security_event.py) | Step 2: Basic Agent Framework (10 minutes) | python | 41 | — |
| [`ch03/06_response_handler.py`](ch03/06_response_handler.py) | Step 3: Add Response Capabilities (10 minutes) | python | 63 | — |
| [`ch03/07_simulate_network_traffic.py`](ch03/07_simulate_network_traffic.py) | Step 4: Put It All Together (5 minutes) | python | 76 | — |
| [`ch03/08_running_your_agent.sh`](ch03/08_running_your_agent.sh) | Running Your Agent | bash | 1 | — |
| [`ch03/09_running_your_agent.yaml`](ch03/09_running_your_agent.yaml) | Running Your Agent | yaml | 22 | — |
| [`ch03/10_agent_scaling_manager.py`](ch03/10_agent_scaling_manager.py) | Scaling Considerations | python | 20 | — |
| **Chapter 4** | | | | |
| [`ch04/01_automation_level.py`](ch04/01_automation_level.py) | The Cybersecurity Adaptation | python | 41 | yes |
| [`ch04/02_hitl_security_agent.py`](ch04/02_hitl_security_agent.py) | Human-in-the-Loop (HITL): Direct Participation Required | python | 41 | yes |
| [`ch04/03_hotl_security_agent.py`](ch04/03_hotl_security_agent.py) | Human-on-the-Loop (HOTL): Monitoring with Intervention Capability | python | 41 | yes |
| [`ch04/04_time_based_kill_switch.py`](ch04/04_time_based_kill_switch.py) | Types of Kill Switches | python | 29 | yes |
| [`ch04/05_threshold_kill_switch.py`](ch04/05_threshold_kill_switch.py) | Types of Kill Switches | python | 57 | yes |
| [`ch04/06_manual_kill_switch.py`](ch04/06_manual_kill_switch.py) | Types of Kill Switches | python | 50 | yes |
| [`ch04/07_comprehensive_kill_switch.py`](ch04/07_comprehensive_kill_switch.py) | Comprehensive Kill Switch System | python | 41 | yes |
| [`ch04/08_compliance_level.py`](ch04/08_compliance_level.py) | Compliance-Ready Architecture | python | 41 | — |
| [`ch04/09_oversight_level.py`](ch04/09_oversight_level.py) | Risk-Based Decision Matrix | python | 41 | yes |
| **Chapter 5** | | | | |
| [`ch05/01_agent_state.py`](ch05/01_agent_state.py) | Layer 1: Foundation (1-10 Agents) | python | 41 | yes |
| [`ch05/02_agent_role.py`](ch05/02_agent_role.py) | Layer 2: Coordination (10-100 Agents) | python | 41 | yes |
| [`ch05/03_poc_metrics.py`](ch05/03_poc_metrics.py) | Phase 1: POC Success Criteria (Months 1-2) | python | 82 | yes |
| [`ch05/04_pilot_configuration.py`](ch05/04_pilot_configuration.py) | Phase 2: Pilot Expansion (Months 3-4) | python | 41 | yes |
| [`ch05/05_deployment_stage.py`](ch05/05_deployment_stage.py) | Phase 3: Production Deployment (Months 5-12) | python | 41 | yes |
| [`ch05/06_basic_agent_deployment.yaml`](ch05/06_basic_agent_deployment.yaml) | Basic Agent Deployment | yaml | 154 | — |
| [`ch05/07_multi_agent_coordination_setup.yaml`](ch05/07_multi_agent_coordination_setup.yaml) | Multi-Agent Coordination Setup | yaml | 99 | — |
| [`ch05/08_keda_scaling_configuration.yaml`](ch05/08_keda_scaling_configuration.yaml) | KEDA Scaling Configuration | yaml | 76 | — |
| [`ch05/09_cost_category.py`](ch05/09_cost_category.py) | Cost Analysis Model | python | 41 | — |
| [`ch05/10_graduated_scaling_strategy.py`](ch05/10_graduated_scaling_strategy.py) | Pitfall 1: The “Big Bang” Deployment | python | 37 | yes |
| [`ch05/11_comprehensive_monitoring.py`](ch05/11_comprehensive_monitoring.py) | Pitfall 2: Monitoring Blind Spots | python | 28 | yes |
| [`ch05/12_configuration_management.py`](ch05/12_configuration_management.py) | Pitfall 3: Configuration Drift | python | 57 | yes |
| **Chapter 6** | | | | |
| [`ch06/01_asset_type.py`](ch06/01_asset_type.py) | Working Example: Building Your First Network Digital Twin | python | 41 | — |
| [`ch06/02_digital_twinroi.py`](ch06/02_digital_twinroi.py) | ROI Calculation Framework for Digital Twins | python | 41 | — |
| [`ch06/03_6_3_autonomous_attack_simulation_agents.txt`](ch06/03_6_3_autonomous_attack_simulation_agents.txt) | 6.3 Autonomous Attack Simulation Agents | text | 15 | yes |
| [`ch06/04_6_4_zero_trust_validation_in_virtual_rep.txt`](ch06/04_6_4_zero_trust_validation_in_virtual_rep.txt) | 6.4 Zero Trust Validation in Virtual Replicas | text | 8 | yes |
| [`ch06/05_6_4_zero_trust_validation_in_virtual_rep.json`](ch06/05_6_4_zero_trust_validation_in_virtual_rep.json) | 6.4 Zero Trust Validation in Virtual Replicas | json | 6 | yes |
| [`ch06/06_try_this_build_a_toy_twin_in_a_week.yaml`](ch06/06_try_this_build_a_toy_twin_in_a_week.yaml) | Try This: Build a Toy Twin in a Week | yaml | 19 | — |
| **Chapter 7** | | | | |
| [`ch07/01_predictive_threat_model.py`](ch07/01_predictive_threat_model.py) | Complete Predictive Threat Model Implementation | python | 41 | yes |
| [`ch07/02_7_2_ai_driven_threat_modeling.json`](ch07/02_7_2_ai_driven_threat_modeling.json) | 7.2 AI‑Driven Threat Modeling | json | 62 | yes |
| [`ch07/03_feature_engineering_and_model_selection.py`](ch07/03_feature_engineering_and_model_selection.py) | Feature Engineering and Model Selection | python | 30 | — |
| [`ch07/04_evaluation_bias_analysis_and_calibration.py`](ch07/04_evaluation_bias_analysis_and_calibration.py) | Evaluation, Bias Analysis, and Calibration | python | 17 | — |
| [`ch07/05_epss_integration.py`](ch07/05_epss_integration.py) | 7.7 EPSS Integration: Real-World Implementation | python | 41 | — |
| **Chapter 8** | | | | |
| [`ch08/01_user_behavior_profile.py`](ch08/01_user_behavior_profile.py) | Working Implementation: Behavioral Baseline Engine | python | 41 | — |
| [`ch08/02_featurize.py`](ch08/02_featurize.py) | Streaming Mini-Lab: Half-Space Trees with River | python | 51 | yes |
| [`ch08/03_example_isolation_forest_for_behavioral.py`](ch08/03_example_isolation_forest_for_behavioral.py) | Example: Isolation Forest for Behavioral Anomalies | python | 22 | — |
| **Chapter 9** | | | | |
| [`ch09/01_deep_dive_interpretable_first_complex_se.py`](ch09/01_deep_dive_interpretable_first_complex_se.py) | Deep Dive: Interpretable First, Complex Second | python | 17 | — |
| [`ch09/02_9_5_advanced_interpretability_techniques.py`](ch09/02_9_5_advanced_interpretability_techniques.py) | 9.5 Advanced Interpretability Techniques | python | 15 | — |
| [`ch09/03_securityai_explainer.py`](ch09/03_securityai_explainer.py) | 9.6 Comprehensive LIME and SHAP Implementation for Security Analytics | python | 41 | — |
| [`ch09/04_building_trust_through_transparency_fram.py`](ch09/04_building_trust_through_transparency_fram.py) | Building Trust Through Transparency Framework | python | 8 | — |
| [`ch09/05_building_trust_through_transparency_fram.txt`](ch09/05_building_trust_through_transparency_fram.txt) | Building Trust Through Transparency Framework | text | 9 | — |
| **Chapter 10** | | | | |
| [`ch10/01_executive_summary_dashboard.txt`](ch10/01_executive_summary_dashboard.txt) | Executive Summary Dashboard | text | 17 | yes |
| [`ch10/02_ai_act_compliance_tracker.py`](ch10/02_ai_act_compliance_tracker.py) | The EU AI Act Compliance Checklist | python | 41 | yes |
| [`ch10/03_governance_framework_decision_matrix.txt`](ch10/03_governance_framework_decision_matrix.txt) | Governance Framework Decision Matrix | text | 17 | yes |
| [`ch10/04_board_ready_governance_framework_templat.txt`](ch10/04_board_ready_governance_framework_templat.txt) | Board-Ready Governance Framework Template | text | 14 | — |
| [`ch10/05_demographic_parity.py`](ch10/05_demographic_parity.py) | 10.6 Bias & Fairness in Practice: A Case Study | python | 11 | — |
| **Chapter 11** | | | | |
| [`ch11/01_step_1_set_up_the_project.sh`](ch11/01_step_1_set_up_the_project.sh) | Step 1: Set Up the Project | bash | 5 | — |
| [`ch11/02_get_user.py`](ch11/02_get_user.py) | Step 1: Set Up the Project | python | 17 | — |
| [`ch11/03_step_2_define_the_agents.py`](ch11/03_step_2_define_the_agents.py) | Step 2: Define the Agents | python | 13 | — |
| [`ch11/04_step_3_integrate_with_ci_cd.yaml`](ch11/04_step_3_integrate_with_ci_cd.yaml) | Step 3: Integrate With CI/CD | yaml | 18 | — |
| [`ch11/05_step_5_example_fix_patch.txt`](ch11/05_step_5_example_fix_patch.txt) | Step 5: Example Fix Patch | text | 5 | — |
| [`ch11/06_11_14_observability_telemetry_and_slos.py`](ch11/06_11_14_observability_telemetry_and_slos.py) | 11.14 Observability, Telemetry, and SLOs | python | 7 | — |
| [`ch11/07_11_15_implementation_deep_dive_autogen_0.yaml`](ch11/07_11_15_implementation_deep_dive_autogen_0.yaml) | 11.15 Implementation Deep Dive: AutoGen 0.6.x and LangGraph Patterns | yaml | 21 | — |
| [`ch11/08_should_fix.py`](ch11/08_should_fix.py) | 11.15 Implementation Deep Dive: AutoGen 0.6.x and LangGraph Patterns | python | 22 | — |
| [`ch11/09_11_20_try_this_hands_on_exercises.sh`](ch11/09_11_20_try_this_hands_on_exercises.sh) | 11.20 Try This: Hands-On Exercises | bash | 2 | — |
| [`ch11/10_create_jira_issue.py`](ch11/10_create_jira_issue.py) | 11.26 Ticketing and ChatOps Integration | python | 12 | — |
| **Chapter 12** | | | | |
| [`ch12/01_alert_context_enrichment.py`](ch12/01_alert_context_enrichment.py) | Alert Context Enrichment | python | 36 | yes |
| [`ch12/02_is_allowlisted.py`](ch12/02_is_allowlisted.py) | L1 Triage Automation | python | 13 | yes |
| [`ch12/03_collect_evidence.py`](ch12/03_collect_evidence.py) | Evidence Collection | python | 9 | yes |
| [`ch12/04_ti_brief.py`](ch12/04_ti_brief.py) | Threat Intelligence Summarization | python | 24 | yes |
| [`ch12/05_post_agent_summary.py`](ch12/05_post_agent_summary.py) | Explanation Interfaces | python | 19 | yes |
| [`ch12/06_key.py`](ch12/06_key.py) | Rate Limits | python | 16 | yes |
| [`ch12/07_should_post.py`](ch12/07_should_post.py) | 12.7 Collaboration Patterns: ChatOps and Beyond | python | 10 | yes |
| [`ch12/08_example_posting_to_slack_via_python.py`](ch12/08_example_posting_to_slack_via_python.py) | Example: Posting to Slack via Python | python | 12 | — |
| [`ch12/09_example_posting_to_slack_via_python.py`](ch12/09_example_posting_to_slack_via_python.py) | Example: Posting to Slack via Python | python | 13 | — |
| [`ch12/10_example_posting_to_slack_via_python.py`](ch12/10_example_posting_to_slack_via_python.py) | Example: Posting to Slack via Python | python | 13 | — |
| [`ch12/11_redact.py`](ch12/11_redact.py) | 12.14 Data Protection, Privacy, and Prompt Hygiene in the SOC | python | 18 | yes |
| [`ch12/12_12_15_robustness_engineering_and_safety.txt`](ch12/12_12_15_robustness_engineering_and_safety.txt) | 12.15 Robustness Engineering and Safety Guardrails | text | 10 | — |
| [`ch12/13_macp_allow.py`](ch12/13_macp_allow.py) | 12.15 Robustness Engineering and Safety Guardrails | python | 14 | — |
| [`ch12/14_call_with_breaker.py`](ch12/14_call_with_breaker.py) | 12.15 Robustness Engineering and Safety Guardrails | python | 17 | — |
| [`ch12/15_eval_case.py`](ch12/15_eval_case.py) | 12.16 Evaluation and Observability | python | 22 | — |
| [`ch12/16_monthly_cost.py`](ch12/16_monthly_cost.py) | 12.17 Capacity Planning and Cost Management | python | 16 | — |
| [`ch12/17_sanitize.py`](ch12/17_sanitize.py) | 12.18 Adversarial Testing and Prompt Injection Defense | python | 25 | — |
| **Chapter 13** | | | | |
| [`ch13/01_model_health_metrics.py`](ch13/01_model_health_metrics.py) | Model Health Dashboard: Real-Time AI System Monitoring | python | 41 | yes |
| [`ch13/02_dashboard_html_template.js`](ch13/02_dashboard_html_template.js) | Dashboard HTML Template | javascript | 149 | — |
| [`ch13/03_psi.py`](ch13/03_psi.py) | 13.2 Drift Detection and Model Recalibration | python | 11 | yes |
| [`ch13/04_safety_guard.py`](ch13/04_safety_guard.py) | 13.4 Security and Compliance Considerations | python | 13 | yes |
| [`ch13/05_integrating_safety_testing_into_your_pip.yaml`](ch13/05_integrating_safety_testing_into_your_pip.yaml) | Integrating Safety Testing Into Your Pipeline | yaml | 24 | — |
| [`ch13/06_synthetic_prompt.py`](ch13/06_synthetic_prompt.py) | 13.10 Synthetic Monitoring and Runbook Automation | python | 33 | — |
| [`ch13/07_incident_severity.py`](ch13/07_incident_severity.py) | The AI Incident Response Framework | python | 41 | yes |
| **Chapter 14** | | | | |
| [`ch14/01_tech_radar_entry.py`](ch14/01_tech_radar_entry.py) | 14.2 Technology Radar: Emerging Threats and Defenses | python | 41 | — |
| [`ch14/02_risk_score.py`](ch14/02_risk_score.py) | 14.4 Attack Surface Expansion and Automation | python | 8 | yes |
| [`ch14/03_14_8_the_ai_enabled_attack_landscape.json`](ch14/03_14_8_the_ai_enabled_attack_landscape.json) | 14.8 The AI-Enabled Attack Landscape | json | 32 | yes |
| [`ch14/04_14_8_the_ai_enabled_attack_landscape.json`](ch14/04_14_8_the_ai_enabled_attack_landscape.json) | 14.8 The AI-Enabled Attack Landscape | json | 33 | yes |
| [`ch14/05_14_8_the_ai_enabled_attack_landscape.json`](ch14/05_14_8_the_ai_enabled_attack_landscape.json) | 14.8 The AI-Enabled Attack Landscape | json | 27 | yes |
| [`ch14/06_14_10_predictive_analytics_and_dynamic_r.py`](ch14/06_14_10_predictive_analytics_and_dynamic_r.py) | 14.10 Predictive Analytics and Dynamic Risk Scoring | python | 15 | — |
| [`ch14/07_career_level.py`](ch14/07_career_level.py) | Interactive Career Framework | python | 41 | — |
| **Chapter 15** | | | | |
| [`ch15/01_15_1_7_example_inventory_template.yaml`](ch15/01_15_1_7_example_inventory_template.yaml) | 15.1.7: Example Inventory Template | yaml | 29 | — |
| [`ch15/02_attack_category.py`](ch15/02_attack_category.py) | Comprehensive AI Agent Red Teaming Framework | python | 41 | yes |
| [`ch15/03_advanced_attack_simulator.py`](ch15/03_advanced_attack_simulator.py) | AI-Specific Attack Simulation Code | python | 41 | yes |
| [`ch15/04_immune_barrier_validation.py`](ch15/04_immune_barrier_validation.py) | Immune System Defense Framework | python | 8 | yes |
| [`ch15/05_innate_immune_response.py`](ch15/05_innate_immune_response.py) | Immune System Defense Framework | python | 8 | yes |
| [`ch15/06_adaptive_immune_response.py`](ch15/06_adaptive_immune_response.py) | Immune System Defense Framework | python | 5 | yes |
| [`ch15/07_immune_memory_update.py`](ch15/07_immune_memory_update.py) | Immune System Defense Framework | python | 6 | yes |
| [`ch15/08_should_persist.py`](ch15/08_should_persist.py) | 15.5: Data and Model Security Deep Dive | python | 13 | — |
| [`ch15/09_insert_embedding.py`](ch15/09_insert_embedding.py) | 15.5: Data and Model Security Deep Dive | python | 8 | — |
| [`ch15/10_15_6_validation_testing_and_assurance.txt`](ch15/10_15_6_validation_testing_and_assurance.txt) | 15.6: Validation, Testing, and Assurance | text | 10 | yes |
| [`ch15/11_15_8_reference_implementations_pattern_e.txt`](ch15/11_15_8_reference_implementations_pattern_e.txt) | 15.8: Reference Implementations (Pattern Examples) | text | 11 | — |
| **Chapter 16** | | | | |
| [`ch16/01_16_1_3_identity_and_access_management.txt`](ch16/01_16_1_3_identity_and_access_management.txt) | 16.1.3 Identity and Access Management | text | 11 | yes |
| [`ch16/02_hardening_level.py`](ch16/02_hardening_level.py) | 16.1.10: AI Agent Hardening Checklist with Automation Scripts | python | 41 | — |
| [`ch16/03_zero_trust_agent_auth.py`](ch16/03_zero_trust_agent_auth.py) | 16.1.11: Zero-Trust Architecture for AI Agent Networks | python | 28 | — |
| [`ch16/04_16_3_4_comprehensive_agent_safety_testin.txt`](ch16/04_16_3_4_comprehensive_agent_safety_testin.txt) | 16.3.4 Comprehensive Agent Safety Testing Frameworks | text | 4 | yes |
| [`ch16/05_injection_generator.py`](ch16/05_injection_generator.py) | 16.3.6.5 Advanced Testing Tools and Frameworks | python | 15 | — |
| [`ch16/06_16_3_6_7_documentation_and_integration.txt`](ch16/06_16_3_6_7_documentation_and_integration.txt) | 16.3.6.7 Documentation and Integration | text | 13 | — |
| [`ch16/07_16_4_2_model_signing_with_sigstore.txt`](ch16/07_16_4_2_model_signing_with_sigstore.txt) | 16.4.2 Model Signing with Sigstore | text | 5 | yes |
| [`ch16/08_secure_model_loader.py`](ch16/08_secure_model_loader.py) | 16.4.3 Model Provenance and Transparency | python | 39 | yes |
| [`ch16/09_python_example_detecting_unusual_tool_us.py`](ch16/09_python_example_detecting_unusual_tool_us.py) | Python Example: Detecting Unusual Tool Usage | python | 15 | yes |
| **Appendix A** | | | | |
| [`appA/01_option_1_cloud_fastest.txt`](appA/01_option_1_cloud_fastest.txt) | Option 1: Cloud (Fastest) | text | 4 | yes |
| [`appA/02_option_2_local_setup.sh`](appA/02_option_2_local_setup.sh) | Option 2: Local Setup | bash | 6 | yes |
| [`appA/03_get_your_api_key_2_minutes.sh`](appA/03_get_your_api_key_2_minutes.sh) | Get Your API Key (2 minutes) | bash | 2 | yes |
| [`appA/04_security_agent.py`](appA/04_security_agent.py) | Minute 5-10: Your First Security Agent | python | 79 | yes |
| [`appA/05_smart_security_agent.py`](appA/05_smart_security_agent.py) | Minute 10-15: Enhance with Real Intelligence | python | 54 | yes |
| [`appA/06_real_time_monitor.py`](appA/06_real_time_monitor.py) | Minute 15-20: Add Real-Time Monitoring | python | 78 | yes |
| [`appA/07_security_dashboard.py`](appA/07_security_dashboard.py) | Minute 20-25: Create Visual Dashboard | python | 71 | yes |
| [`appA/08_analyze_log.py`](appA/08_analyze_log.py) | Quick Deploy to Cloud | python | 32 | yes |
| [`appA/09_deploy_to_production.sh`](appA/09_deploy_to_production.sh) | Deploy to Production: | bash | 19 | yes |
| **Appendix B** | | | | |
| [`appB/01_code_license_declaration.txt`](appB/01_code_license_declaration.txt) | Code License Declaration | text | 21 | yes |
| [`appB/02_github_repository_structure.txt`](appB/02_github_repository_structure.txt) | 🚀 GitHub Repository Structure | text | 33 | yes |
| **Appendix C** | | | | |
| [`appC/01_policy_configuration_framework.yaml`](appC/01_policy_configuration_framework.yaml) | Policy Configuration Framework | yaml | 72 | — |
| [`appC/02_threat_level.py`](appC/02_threat_level.py) | Runtime Enforcement Engine | python | 321 | — |
| [`appC/03_approval_priority.py`](appC/03_approval_priority.py) | Human-in-the-Loop (HITL) Implementation | python | 301 | — |
| [`appC/04_hotl_production_monitor.py`](appC/04_hotl_production_monitor.py) | Human-on-the-Loop (HOTL) Implementation | python | 170 | — |
| [`appC/05_hic_production_orchestrator.py`](appC/05_hic_production_orchestrator.py) | Human-in-Command (HIC) Implementation | python | 299 | — |
| [`appC/06_comprehensive_implementation.txt`](appC/06_comprehensive_implementation.txt) | Comprehensive Implementation | text | 265 | — |
| [`appC/07_security_level.py`](appC/07_security_level.py) | Implementation Code for OAS | python | 374 | — |
| [`appC/08_deployment_sequence.sh`](appC/08_deployment_sequence.sh) | Deployment Sequence | bash | 38 | — |
| **Appendix D** | | | | |
| [`appD/01_implementation_deep_dive_automated_alert.txt`](appD/01_implementation_deep_dive_automated_alert.txt) | Implementation Deep Dive: Automated Alert Triage | text | 24 | — |
| [`appD/02_calculate_containment_roi.py`](appD/02_calculate_containment_roi.py) | ROI Calculation Framework | python | 49 | — |
| [`appD/03_case_study_ueba_implementation_at_scale.txt`](appD/03_case_study_ueba_implementation_at_scale.txt) | Case Study: UEBA Implementation at Scale | text | 37 | — |
| [`appD/04_attack_path_predictor.py`](appD/04_attack_path_predictor.py) | Advanced Implementation: Attack Path Prediction | python | 88 | — |
| [`appD/05_case_study_autonomous_soc_implementation.txt`](appD/05_case_study_autonomous_soc_implementation.txt) | Case Study: Autonomous SOC Implementation | text | 23 | — |
| [`appD/06_case_study_autonomous_soc_implementation.txt`](appD/06_case_study_autonomous_soc_implementation.txt) | Case Study: Autonomous SOC Implementation | text | 21 | — |
| [`appD/07_case_study_autonomous_soc_implementation.txt`](appD/07_case_study_autonomous_soc_implementation.txt) | Case Study: Autonomous SOC Implementation | text | 20 | — |
| [`appD/08_calculate_comprehensive_roi.py`](appD/08_calculate_comprehensive_roi.py) | Total Cost of Ownership (TCO) Model | python | 83 | — |
| **Appendix E** | | | | |
| [`appE/01_your_python_environment_getting_it_right.sh`](appE/01_your_python_environment_getting_it_right.sh) | Your Python Environment - Getting It Right the First Time | bash | 13 | — |
| [`appE/02_your_python_environment_getting_it_right.sh`](appE/02_your_python_environment_getting_it_right.sh) | Your Python Environment - Getting It Right the First Time | bash | 10 | — |
| [`appE/03_ai_agent_frameworks_choose_your_weapons.sh`](appE/03_ai_agent_frameworks_choose_your_weapons.sh) | AI Agent Frameworks - Choose Your Weapons Wisely | bash | 26 | — |
| [`appE/04_security_tools_your_digital_armor.sh`](appE/04_security_tools_your_digital_armor.sh) | Security Tools - Your Digital Armor | bash | 46 | — |
| [`appE/05_security_tools_your_digital_armor.py`](appE/05_security_tools_your_digital_armor.py) | Security Tools - Your Digital Armor | python | 18 | — |
| [`appE/06_explainability_and_monitoring_see_everyt.sh`](appE/06_explainability_and_monitoring_see_everyt.sh) | Explainability and Monitoring - See Everything | bash | 29 | — |
| [`appE/07_setup_logging.py`](appE/07_setup_logging.py) | Explainability and Monitoring - See Everything | python | 29 | — |
| [`appE/08_why_visual_workflows_matter.sh`](appE/08_why_visual_workflows_matter.sh) | Why Visual Workflows Matter | bash | 16 | — |
| [`appE/09_why_visual_workflows_matter.py`](appE/09_why_visual_workflows_matter.py) | Why Visual Workflows Matter | python | 45 | — |
| [`appE/10_the_power_of_local_intelligence.sh`](appE/10_the_power_of_local_intelligence.sh) | The Power of Local Intelligence | bash | 13 | — |
| [`appE/11_local_security_agent.py`](appE/11_local_security_agent.py) | The Power of Local Intelligence | python | 65 | — |
| [`appE/12_the_power_of_local_intelligence.txt`](appE/12_the_power_of_local_intelligence.txt) | The Power of Local Intelligence | text | 17 | — |
| [`appE/13_building_secure_scalable_containers.sh`](appE/13_building_secure_scalable_containers.sh) | Building Secure, Scalable Containers | bash | 42 | — |
| [`appE/14_building_secure_scalable_containers.yaml`](appE/14_building_secure_scalable_containers.yaml) | Building Secure, Scalable Containers | yaml | 106 | — |
| [`appE/15_building_your_red_team_environment.sh`](appE/15_building_your_red_team_environment.sh) | Building Your Red Team Environment | bash | 15 | — |
| [`appE/16_test_agent_security.py`](appE/16_test_agent_security.py) | Building Your Red Team Environment | python | 75 | — |
| [`appE/17_complete_observability_stack.txt`](appE/17_complete_observability_stack.txt) | Complete Observability Stack | text | 28 | — |
| [`appE/18_complete_observability_stack.json`](appE/18_complete_observability_stack.json) | Complete Observability Stack | json | 44 | — |
| [`appE/19_deployment_validator.py`](appE/19_deployment_validator.py) | Deployment Readiness Checklist | python | 136 | — |
| [`appE/20_multi_cloud_deployment_strategies.sh`](appE/20_multi_cloud_deployment_strategies.sh) | Multi-Cloud Deployment Strategies | bash | 31 | — |
| [`appE/21_quantum_safe_agent.py`](appE/21_quantum_safe_agent.py) | Quantum-Safe Cryptography Lab | python | 62 | — |
| [`appE/22_security_state.py`](appE/22_security_state.py) | Multi-Agent Coordination Lab | python | 164 | — |
| [`appE/23_rate_limited_agent.py`](appE/23_rate_limited_agent.py) | Common Issues and Solutions | python | 27 | — |
| [`appE/24_memory_managed_agent.py`](appE/24_memory_managed_agent.py) | Common Issues and Solutions | python | 43 | — |
| [`appE/25_common_issues_and_solutions.sh`](appE/25_common_issues_and_solutions.sh) | Common Issues and Solutions | bash | 24 | — |
| [`appE/26_model_drift_detector.py`](appE/26_model_drift_detector.py) | Common Issues and Solutions | python | 54 | — |
| **Appendix G** | | | | |
| [`appG/01_security_event_generator.py`](appG/01_security_event_generator.py) | Synthetic Data Generation | python | 26 | — |
| [`appG/02_add_differential_privacy.py`](appG/02_add_differential_privacy.py) | Privacy-Preserving Techniques | python | 5 | — |
| **Appendix H** | | | | |
| [`appH/01_secure_input_pipeline.py`](appH/01_secure_input_pipeline.py) | Protecting the Agent’s Perception Layer | python | 19 | yes |
| [`appH/02_maintaining_human_authority_over_ai_agen.txt`](appH/02_maintaining_human_authority_over_ai_agen.txt) | Maintaining Human Authority Over AI Agents | text | 17 | yes |
| [`appH/03_agent_observability.py`](appH/03_agent_observability.py) | Making the Black Box Transparent | python | 26 | yes |
| [`appH/04_aligning_with_regulations_and_values.txt`](appH/04_aligning_with_regulations_and_values.txt) | Aligning with Regulations and Values | text | 21 | yes |
| [`appH/05_failure_mode_tests.py`](appH/05_failure_mode_tests.py) | Building Anti-Fragile AI Agents | python | 19 | yes |
