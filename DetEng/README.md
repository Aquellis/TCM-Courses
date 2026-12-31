# Detection Engineering for Beginners

The course curriculum includes learning about the following:
* Theory
   * Roles within Security Operations
   * SIEM
   * Detection Engineering workflows
   * MITRE ATT&CK framework
* Lab Building
* Elastic SIEM Configuration
    * Installing Elastic agents
    * Confirming Zeek logging
    * Installing and configuring Sysmon
* Creating and executing 3 attack scenarios
    * Creating Elastic detections covering each scenario
* Atomic Red Team
    * Installing Atomic Red Team
    * Running an Atomic
    * Writing a custom Atomic
* TOML
    * TOML overview
    * Creating detections in TOML
    * Validating TOML format using Python
    * Converting Elastic detections to TOML files
* Creating Elastic API integrations using Python
* GitHub Actions
    * Creating custom GitHub Actions
* Creating GitHub status badges

## Course Project

This course project includes:
* Adversary emulation via 3 attack scenarios 
* Using Zeek to collect logs from the Windows victim VM
* Creating rules and alerts in Elastic to catch malicious activity
* Converting Elastic detections to TOML files
* Creating Elastic API integrations using Python

## Lab Architecture
![archDiagram](../Images/DetEngArchDiagram.png)

### GitHub Actions Status Badges
[![TOML and MITRE Validation](https://github.com/Aquellis/TCM-Courses/actions/workflows/toml_mitre_validation.yml/badge.svg)](https://github.com/Aquellis/TCM-Courses/actions/workflows/toml_mitre_validation.yml)

[![Send All Detections to Elastic](https://github.com/Aquellis/TCM-Courses/actions/workflows/send_detections_to_elastic.yml/badge.svg)](https://github.com/Aquellis/TCM-Courses/actions/workflows/send_detections_to_elastic.yml)

[![Send All Detection Updates to Elastic](https://github.com/Aquellis/TCM-Courses/actions/workflows/elastic_sync.yml/badge.svg)](https://github.com/Aquellis/TCM-Courses/actions/workflows/elastic_sync.yml)

[![Metrics](https://github.com/Aquellis/TCM-Courses/actions/workflows/metrics.yml/badge.svg)](https://github.com/Aquellis/TCM-Courses/actions/workflows/metrics.yml)
