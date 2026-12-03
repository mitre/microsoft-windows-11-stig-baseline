# Microsoft Windows 11 Security Technical Implementation Guide

This InSpec Profile was created to facilitate testing and auditing of `Microsoft Windows 11`
infrastructure and applications when validating compliancy with [Department of Defense (DoD) STIG](https://public.cyber.mil/stigs/)
requirements.

- Profile Version: **2.2.0**
- Benchmark Date: **15 Nov 2024**
- Benchmark Version: **Version 2 Release 2 (V2R2)**

This profile was developed to reduce the time it takes to perform a security checks based upon the
STIG Guidance from the Defense Information Systems Agency (DISA) in partnership between the DISA Services Directorate (SD) and the DISA Risk Management Executive (RME) office.

The results of a profile run will provide information needed to support an Authority to Operate (ATO)
decision for the applicable technology.

The Microsoft Windows 11 STIG Profile uses the [InSpec](https://github.com/inspec/inspec)
open-source compliance validation language to support automation of the required compliance, security
and policy testing for Assessment and Authorization (A&A) and Authority to Operate (ATO) decisions
and Continuous Authority to Operate (cATO) processes.

Table of Contents
=================

- [STIG Benchmark  Information](#benchmark-information)

- [Getting Started](#getting-started)
  - [Intended Usage](#intended-usage)
  - [Tailoring to Your Environment](#tailoring-to-your-environment)
  - [Testing the Profile Controls](#testing-the-profile-controls)
- [Running the Profile](#running-the-profile)
  - [Running Locally on Windows with mise](#running-locally-on-windows-with-mise)
  - [Directly from Github](#directly-from-github)
  - [Using a local Archive copy](#using-a-local-archive-copy)
  - [Different Run Options](#different-run-options)
- [Using Heimdall for Viewing Test Results](#using-heimdall-for-viewing-test-results)

## Benchmark Information

The DISA RME and DISA SD Office, along with their vendor partners, create and maintain a set of Security Technical Implementation Guides for applications, computer systems and networks
connected to the Department of Defense (DoD). These guidelines are the primary security standards
used by the DoD agencies. In addition to defining security guidelines, the STIGs also stipulate
how security training should proceed and when security checks should occur. Organizations must
stay compliant with these guidelines or they risk having their access to the DoD terminated.

Requirements associated with the Microsoft Windows 11 STIG are derived from the
[Security Requirements Guides](https://csrc.nist.gov/glossary/term/security_requirements_guide)
and align to the [National Institute of Standards and Technology](https://www.nist.gov/) (NIST)
[Special Publication (SP) 800-53](https://csrc.nist.gov/Projects/risk-management/sp800-53-controls/release-search#!/800-53)
Security Controls, [DoD Control Correlation Identifier](https://public.cyber.mil/stigs/cci/) and related standards.

The Microsoft Windows 11 STIG profile checks were developed to provide technical implementation
validation to the defined DoD requirements, the guidance can provide insight for any organizations wishing
to enhance their security posture and can be tailored easily for use in your organization.

## Getting Started  

### InSpec (CINC-auditor) setup

For maximum flexibility/accessibility `cinc-auditor`, the open-source packaged binary version of Chef InSpec should be used,
compiled by the CINC (CINC Is Not Chef) project in coordination with Chef using Chef's always-open-source InSpec source code.
For more information see [CINC Home](https://cinc.sh/)

It is intended and recommended that CINC-auditor and this profile executed from a **"runner"** host
(such as a DevOps orchestration server, an administrative management system, or a developer's workstation/laptop)
against the target. This can be any Unix/Linux/MacOS or Windows runner host, with access to the Internet.

> [!TIP]
> **For the best security of the runner, always install on the runner the latest version of CINC-auditor and any other supporting language components.**

To install CINC-auditor on a UNIX/Linux/MacOS platform use the following command:

```bash
curl -L https://omnitruck.cinc.sh/install.sh | sudo bash -s -- -P cinc-auditor
```

To install CINC-auditor on a Windows platform (Powershell) use the following command:

```powershell
. { iwr -useb https://omnitruck.cinc.sh/install.ps1 } | iex; install -project cinc-auditor
```

To confirm successful install of cinc-auditor:

```
cinc-auditor -v
```

Latest versions and other installation options are available at [CINC Auditor](https://cinc.sh/start/auditor/) site.

### Intended Usage

1. The latest `released` version of the profile is intended for use in A&A testing, as well as
    providing formal results to Authorizing Officials and Identity and Access Management (IAM)s.
    Please use the `released` versions of the profile in these types of workflows.

2. The `main` branch is a development branch that will become the next release of the profile.
    The `main` branch is intended for use in _developing and testing_ merge requests for the next
    release of the profile, and _is not intended_ be used for formal and ongoing testing on systems.

### Tailoring to Your Environment

This profile uses InSpec Inputs to provide flexibility during testing. Inputs allow for
customizing the behavior of Chef InSpec profiles.

InSpec Inputs are defined in the `inspec.yml` file. The `inputs` configured in this
file are **profile definitions and defaults for the profile** extracted from the profile
guidances and contain metadata that describe the profile, and shouldn't be modified.

InSpec provides several methods for customizing profile behaviors at run-time that does not require
modifying the `inspec.yml` file itself (see [Using Customized Inputs](#using-customized-inputs)).

The following inputs are permitted to be configured in an inputs `.yml` file (often named inputs.yml)
for the profile to run correctly on a specific environment, while still complying with the security
guidance document intent. This is important to prevent confusion when test results are passed downstream
to different stakeholders under the _security guidance name used by this profile repository_

For changes beyond the inputs cited in this section, users can create an _organizationally-named overlay repository_.
For more information on developing overlays, reference the [MITRE SAF Training](https://mitre-saf-training.netlify.app/courses/beginner/10.html)

#### Example of tailoring Inputs _While Still Complying_ with the security guidance document for the profile

```yaml
  # This file specifies the attributes for the configurable controls
  # used by the Microsoft Windows 11 STIG profile.

  # Disable controls that are known to consistently have long run times
  disable_slow_controls: [true or false]

  # A unique list of administrative users
  admins_list: [admin1, admin2, admin3]

  # List of configuration files for the specific system
  logging_conf_files: [
    <dir-path-1>/*.conf
    <dir-path-2>/*.conf
  ]
  
  ...
```

> [!NOTE]
>Inputs are variables that are referenced by control(s) in the profile that implement them.
 They are declared (defined) and given a default value in the `inspec.yml` file.

#### Using Customized Inputs

Customized inputs may be used at the CLI by providing an input file or a flag at execution time.

1. Using the `--input` flag
  
    Example: `[inspec or cinc-auditor] exec <my-profile.tar.gz> --input disable_slow_controls=true`

2. Using the `--input-file` flag.

    Example: `[inspec or cinc-auditor] exec <my-profile.tar.gz> --input-file=<my_inputs_file.yml>`

>[!TIP]
> For additional information about `input` file examples reference the [MITRE SAF Training](https://mitre.github.io/saf-training/courses/beginner/06.html#input-file-example)

Chef InSpec Resources:

- [InSpec Profile Documentation](https://docs.chef.io/inspec/profiles/).
- [InSpec Inputs](https://docs.chef.io/inspec/profiles/inputs/).
- [inspec.yml](https://docs.chef.io/inspec/profiles/inspec_yml/).

### Testing the Profile Controls

This repository uses [mise](https://mise.jdx.dev/) to manage the Ruby toolchain
and the development tasks. mise pins the Ruby version in `mise.toml`, and Bundler
resolves the gems from `Gemfile.lock`, so every contributor runs the same
versions on macOS, Windows, and Linux.

#### Requirements

- Git and mise. For Windows, see
  [Running locally on Windows with mise](#running-locally-on-windows-with-mise).
  For macOS and Linux, see the
  [mise installation guide](https://mise.jdx.dev/getting-started.html).
- Internet access the first time you set up, to download Ruby and the gems.

You do not need to install Ruby yourself; mise provides the version pinned in
`mise.toml`. From the repository folder:

```bash
mise trust
mise install
mise run setup
```

#### Testing Commands

Linting and validating controls:

```bash
mise run check       # Validate the InSpec profile
mise run lint        # Run the RuboCop linter
mise run lint-fix    # Autocorrect RuboCop offenses (only when it is safe)
mise run pre-commit  # Run the linter and the profile validation together
```

Ensure the controls are ready to be committed into the repo:

```bash
mise run pre-commit
```

These tasks resolve the gem versions recorded in `Gemfile.lock`, and they load
the project environment themselves, so they work whether or not mise is
activated in your shell.

## Running the Profile

### Running locally on Windows with mise

mise manages the project's Ruby version and provides shortcuts for installing
dependencies, validating the profile, and running assessments.

#### Prerequisites

- Windows 11 for the local assessment.
- Git and mise installed.
- A local copy of this repository.
- Internet access for downloading tools and dependencies during setup.

To install Git and mise using PowerShell:

```powershell
winget install --id Git.Git --exact
winget install --id jdx.mise --exact
```

Close and reopen PowerShell after installation.

If you have not downloaded the repository:

```powershell
git clone https://github.com/mitre/microsoft-windows-11-stig-baseline.git
cd microsoft-windows-11-stig-baseline
```

Otherwise, open PowerShell in your existing repository folder.

#### Setting up the project

Review `mise.toml` and `Gemfile`, then run these commands individually:

```powershell
mise trust
mise install
mise run setup
```

- `mise trust` permits mise to use the project's configuration.
- `mise install` installs the Ruby version specified in `mise.toml`.
- `mise run setup` installs the project's Ruby dependencies, generates local Bundler launchers, and adds the configured Windows, MacOS, and Linux platforms to 'Gemfile.lock'

The lockfile records dependency versions and platform variants. Adding platforms does not install every platform's packages on your computer.

Wait for setup to finish successfully before continuing

#### Activating mise in PowerShell

From the repository folder, activate mise in the current PowerShell session:

```powershell
mise activate pwsh | Out-String | Invoke-Expression
```

Wait for the prompt to return before entering the next command.

Activation makes the project's Ruby and local command launchers available
to PowerShell. Repeat this step whenever you open a new PowerShell window,
including an administrator window, unless you have already configured
automatic mise activation in your PowerShell profile.

To activate mise automatically in every new window, add it to your PowerShell
profile once:

```powershell
if (-not (Test-Path $PROFILE)) { New-Item -ItemType File -Path $PROFILE -Force }
Add-Content $PROFILE 'mise activate pwsh | Out-String | Invoke-Expression'
```

Open a new PowerShell window afterwards for the change to take effect.

Use `pwsh` if `$PSVersionTable.PSEdition` reports `Core` (PowerShell 7 and
later), or `powershell` if it reports `Desktop` (Windows PowerShell 5.1). mise
generates a different hook for each, and it cannot detect the shell on Windows,
so the name must be supplied. If the profile line appears to have no effect,
check `Get-ExecutionPolicy`; a restricted policy prevents the profile from
running at all, and `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
is the usual remedy.

Without activation, the project's commands are not on `PATH`. PowerShell
reports that `cinc-auditor` is not a recognized cmdlet, and the launcher in
`.bin-win` cannot find Ruby. `mise run` tasks are unaffected.

Verify the selected Ruby version, command location, and CINC Auditor version:

```powershell
ruby --version
Get-Command cinc-auditor
cinc-auditor --version
```

The resolved CINC Auditor command should point to the project's local
launcher rather than an unrelated installation.

Validate the profile:

```powershell
cinc-auditor check .
```

`check` validates the profile; it does not assess the computer's security
settings.

#### Run the local assessment

Open PowerShell as administrator, navigate to the repository folder, and
activate mise in that window:

```powershell
mise activate pwsh | Out-String | Invoke-Expression
```

Then run:

```powershell
cinc-auditor exec . --reporter=cli json:localhost-results.json
```

This displays results in the terminal and writes a JSON report named
`localhost-results.json`.

The `.` selects the profile in the current directory. Without a remote
target option, the assessment runs against the same Windows computer on
which you execute the command.

#### Common execution options

| Option | Purpose |
| --- | --- |
| `--reporter=cli` | Display results in the terminal. |
| `--reporter=json:results.json` | Write results to a JSON file. |
| `--reporter=cli json:results.json` | Display results and write a JSON file. |
| `--input-file=inputs.yml` | Load inputs from an existing YAML file. |
| `--input name=value` | Supply a profile input on the command line. |
| `--controls CONTROL_ID` | Run a specific control. |
| `--help` | Display available execution options. |

Use input names and value types expected by the profile. Review `inspec.yml`
and the relevant control code when preparing environment-specific inputs.

#### Examples

Display results and save a report with a custom filename:

```powershell
cinc-auditor exec . --reporter=cli json:my-results.json
```

Save JSON without the terminal results reporter:

```powershell
cinc-auditor exec . --reporter=json:my-results.json
```

Use an existing input file:

```powershell
cinc-auditor exec . --input-file=inputs.yml --reporter=cli json:my-results.json
```

Use an input-file path containing spaces:

```powershell
cinc-auditor exec . --input-file="C:\Assessment Files\inputs.yml" --reporter=cli json:my-results.json
```

Run one control, replacing `CONTROL_ID` with an actual ID from the profile:

```powershell
cinc-auditor exec . --controls CONTROL_ID --reporter=cli json:single-control-results.json
```

Show execution help:

```powershell
cinc-auditor exec . --help
```

Output filenames and input options can be changed on each run without
editing `mise.toml`. Run the examples from the repository folder. Reusing
an output filename replaces the previous report.

#### Optional mise task shortcuts

The repository also provides tasks for common operations:

| Command | Purpose |
| --- | --- |
| `mise run setup` | Install dependencies and prepare the project's launchers and lockfile platforms. |
| `mise run check` | Validate the profile. |
| `mise run scan` | Assess the local computer, display results, and write `results.json`. |
| `mise run inspec -- OPTIONS` | Assess the profile using caller-supplied InSpec options. |
| `mise run lint` | Run the RuboCop linter. |
| `mise run lint-fix` | Autocorrect safe RuboCop offenses. |
| `mise run pre-commit` | Run the linter and the profile validation together. |

For example:

```powershell
mise run inspec -- --reporter=cli json:custom-results.json
```

The `inspec` task already includes `exec .`, so supply execution options
rather than another `exec` subcommand.

The standalone `--` separates mise's arguments from the options forwarded
to CINC Auditor. Keep a space on both sides of this separator. This
separator is not needed when invoking `cinc-auditor` directly.

mise tasks load the project's environment themselves. Shell activation is
needed for the direct commands shown above.

#### View results in Heimdall

After the assessment finishes, confirm that the output file exists:

```powershell
Get-Item .\localhost-results.json
```

Use the filename you selected if it differs from this example.

Load the JSON file into your team's Heimdall instance to explore passed,
failed, and skipped controls.

Failed controls can produce a nonzero exit status even when the assessment
finishes and writes a report. Review the final summary and any execution
errors before interpreting the findings.

#### Troubleshooting

**PowerShell does not recognize `cinc-auditor`**

Confirm that you are in the repository folder and that `mise run setup`
completed successfully. Activate mise in the current window:

```powershell
mise activate pwsh | Out-String | Invoke-Expression
```

Wait for the prompt to return, then retry:

```powershell
Get-Command cinc-auditor
cinc-auditor --version
```

If the command still cannot be found, inspect the local launchers:

```powershell
Get-ChildItem .\.bin
Get-ChildItem .\.bin-win
```

For diagnosis, check whether it works inside mise's environment:

```powershell
mise exec -- cinc-auditor --version
```

If this works while the direct command fails, check shell activation and
PATH configuration.

**MSYS2 is missing**

Some Ruby dependencies require native build tools. If setup reports that
MSYS2 is unavailable, run:

```powershell
mise exec -- ridk install
```

Follow the prompts to install MSYS2 and its development toolchain, then retry:

```powershell
mise run setup
```

If the installer attempts to download an unavailable MSYS2 release, install
MSYS2 from https://www.msys2.org/ and then run:

```powershell
mise exec -- ridk install 3
mise run setup
```

**Dependency installation fails**

Capture the installation output for diagnosis:

```powershell
mise exec -- bundle install --jobs=1 --no-color > setup-log.txt 2>&1
```

Inspect the end of the log:

```powershell
Get-Content setup-log.txt -Tail 40
```

Resolve setup errors before running profile validation or assessments.

**A profile input has no value**

Inspect the named input in `inspec.yml` and the relevant controls. Supply an
appropriate value through an input file or `--input` when required. Do not
invent a value merely to suppress the warning.

**InSpec treats an option as a profile name**

Check the command's spacing. Options such as `--reporter=cli` and
`--input-file=inputs.yml` must not contain a space between the two hyphens
and the option name.

Keep generated reports, setup logs, and machine-specific input files out of
commits unless they are intentionally part of the contribution.


### Directly from Github

This option is best used when network connectivity is available and policies permit
access to the hosting repository.

```bash
# Using `ssh` transport
bundle exec [inspec or cinc-auditor] exec https://github.com/mitre/microsoft-windows-11-stig-baseline/archive/main.tar.gz --input-file=<your_inputs_file.yml> -t ssh://<hostname>:<port> --sudo --reporter=cli json:<your_results_file.json> --enhanced-outcomes

# Using `winrm` transport
bundle exec [inspec or cinc-auditor] exec https://github.com/mitre/microsoft-windows-11-stig-baseline/archive/master.tar.gz --target winrm://<hostip> --user '<admin-account>' --password=<password> --input-file=<path_to_your_inputs_file/name_of_your_inputs_file.yml> --reporter=cli json:<path_to_your_output_file/name_of_your_output_file.json> --enhanced-outcomes
```

### Using a local Archive copy

If your runner is not always expected to have direct access to the profile's hosted location,
use the following steps to create an archive bundle of this overlay and all of its dependent tests:

Git is required to clone the InSpec profile using the instructions below.
Git can be downloaded from the [Git Web Site](https://git-scm.com/book/en/v2/Getting-Started-Installing-Git).

When the **"runner"** host uses this profile overlay for the first time, follow these steps:

```bash
mkdir profiles
cd profiles
git clone https://github.com/mitre/microsoft-windows-11-stig-baseline.git
bundle exec [inspec or cinc-auditor] archive microsoft-windows-11-stig-baseline --enhanced-outcomes

# Using `ssh` transport
bundle exec [inspec or cinc-auditor] exec <name of generated archive> --input-file=<your_inputs_file.yml> -t ssh://<hostname>:<port> --sudo --reporter=cli json:<your_results_file.json> --enhanced-outcomes

# Using `winrm` transport
bundle exec [inspec or cinc-auditor] exec <name of generated archive> --target winrm://<hostip> --user '<admin-account>' --password=<password> --input-file=<path_to_your_inputs_file/name_of_your_inputs_file.yml> --reporter=cli json:<path_to_your_output_file/name_of_your_output_file.json> --enhanced-outcomes
```

For every successive run, follow these steps to always have the latest version of this profile baseline:

```bash
cd microsoft-windows-11-stig-baseline
git pull
cd ..
bundle exec [inspec or cinc-auditor] archive microsoft-windows-11-stig-baseline --overwrite

# Using `ssh` transport
bundle exec [inspec or cinc-auditor] exec <name of generated archive> --input-file=<your_inputs_file.yml> -t ssh://<hostname>:<port> --sudo --reporter=cli json:<your_results_file.json> --enhanced-outcomes

# Using `winrm` transport
bundle exec [inspec or cinc-auditor] exec <name of generated archive> --target winrm://<hostip> --user '<admin-account>' --password=<password> --input-file=<path_to_your_inputs_file/name_of_your_inputs_file.yml> --reporter=cli json:<path_to_your_output_file/name_of_your_output_file.json> --enhanced-outcomes
```

## Different Run Options

[Full exec options](https://docs.chef.io/inspec/cli/#options-3)

## Using Heimdall for Viewing Test Results

The JSON results output file can be loaded into **[Heimdall-Lite](https://heimdall-lite.mitre.org/)**
or **[Heimdall-Server](https://github.com/mitre/heimdall2)** for a user-interactive, graphical view of the profile scan results.

Heimdall-Lite is a `browser only` viewer that allows you to easily view your results directly and locally rendered in your browser.
Heimdall-Server is configured with a `data-services backend` allowing for data persistency to a database (PostgreSQL).
For more detail on feature capabilities see [Heimdall Features](https://github.com/mitre/heimdall2?tab=readme-ov-file#features)

Heimdall can **_export your results into a DISA Checklist (CKL) file_** for easily uploading into eMass using the `Heimdall Export` function.

Depending on your environment restrictions, the [SAF CLI](https://saf-cli.mitre.org) can be used to run a local docker instance
of Heimdall-Lite via the `saf view:heimdall` command.

Additionally both Heimdall applications can be deployed via docker, kubernetes, or the installation packages.

## Authors

[Defense Information Systems Agency (DISA)](https://www.disa.mil/)

[STIG support by DISA Risk Management Team and Cyber Exchange](https://public.cyber.mil/)

[MITRE Security Automation Framework Team](https://saf.mitre.org)

## NOTICE

© 2018-2025 The MITRE Corporation.

Approved for Public Release; Distribution Unlimited. Case Number 18-3678.

## NOTICE

MITRE hereby grants express written permission to use, reproduce, distribute, modify, and otherwise leverage this software to the extent permitted by the licensed terms provided in the LICENSE.md file included with this project.

## NOTICE  

This software was produced for the U. S. Government under Contract Number HHSM-500-2012-00008I, and is subject to Federal Acquisition Regulation Clause 52.227-14, Rights in Data-General.  

No other use other than that granted to the U. S. Government, or to those acting on behalf of the U. S. Government under that Clause is authorized without the express written permission of The MITRE Corporation.

For further information, please contact The MITRE Corporation, Contracts Management Office, 7515 Colshire Drive, McLean, VA  22102-7539, (703) 983-6000.

## NOTICE

[DISA STIGs are published by DISA IASE](https://public.cyber.mil/stigs/)
