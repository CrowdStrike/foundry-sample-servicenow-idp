# ServiceNow CMDB Ingest for Identity Protection

## 1. Executive Overview
This Foundry application integrates CrowdStrike's Identity Protection (IDP) with ServiceNow's Configuration Management Database (CMDB) to automatically manage access policies. The application bridges the gap between ServiceNow access approvals and IDP policy enforcement, eliminating manual synchronization processes. It ensures users can only access servers and applications they're explicitly authorized to access through ServiceNow requests, effectively preventing lateral movement within the network.

Target users include organizations that use both CrowdStrike IDP and ServiceNow CMDB for access management, particularly those concerned with maintaining strict access controls while streamlining administrative workflows.

## 2. Application Capabilities
- **Automated Policy Synchronization**: Automatically creates IDP policies based on ServiceNow CMDB access approvals
- **Initial Bulk Synchronization**: Performs "Cold Boot" processing of existing ServiceNow CMDB access relationships
- **Reconciliation Logic**: Implements periodic checks to verify ServiceNow CMDB and IDP policies remain in sync
- **Policy Management**: Handles the creation, and effective updating of IDP policies despite API limitations
- **Policy Deletion for Retired Users/Hosts**: Automatically deletes IDP policies when associated users or hosts are marked as retired via `userRetired` and `hostRetired` columns in ServiceNow CMDB
- **Email Notification Summaries**: Sends an HTML email summary after each workflow execution with counts of policy actions taken

## 3. Installation Guide
### Prerequisites
- **Falcon Foundry, Falcon Insight, Falcon Next-Gen SIEM, or Charlotte Agentic SOAR.** Any one of these [lets you install Falcon Foundry apps](https://docs.crowdstrike.com/access?ft:originId=y3b1305d). The base [execution entitlement tier](https://docs.crowdstrike.com/access?ft:originId=oe5fed33) includes 10,000 action executions a month.
- **Falcon Identity Protection.** The app creates, updates, and deletes Identity Protection policy rules.
- **Falcon Next-Gen SIEM.** The synchronizer workflow writes its results to a log repository you search from Falcon Next-Gen SIEM.
- **ServiceNow instance with CMDB.** You enter the instance URL and service account credentials at install time. The account needs read access to your CMDB access table (see [ServiceNow service account](#servicenow-service-account)), and object GUIDs for Active Directory users and machines must be available in CMDB.
- **Scopes.** The app asks for `identity-policy-rules:read` and `identity-policy-rules:write` to look up, create, update, and delete Identity Protection policy rules, plus `identity-entities:read` and `identity-graphql:write` for Identity Protection entity data.
- **Roles.** Installing needs App User, App Developer, or Falcon Administrator. The app defines no roles of its own, so anyone in your CID can use it once it's installed.

### Installation Steps
1. Deploy the application through CrowdStrike Foundry
2. Test and set GET__api_now_table_tablename operation's response schema
3. In ServiceNow to IDP policy rules synchronizer workflow, ensure the ```write to log repo``` action has the right foundry app id.
4. Release the application.
5. Go to App catalog and install the application.
6. Configure ServiceNow connection settings:
    - ServiceNow instance URL
    - Service account credentials
7. Configure email recipients for execution summary notifications (required field)
8. Configure schedule trigger settings:
    - How often (e.g., hourly, daily)
    - Start time
    - Time zone
9. Configure Workflow parameters.
10. Execute ServiceNow to IDP policy rules synchronizer workflow

## 4. User Guide
### ServiceNow CMDB Table
There should be an access table created that returns records similar to the following via Table API response. The records in this table serve as the source of truth for creating IDP Policy rules.

![ServiceNow records](servicenowRecords2.png)

### Foundry Artifacts
The following artifacts are used in this app.

#### Authorization
Authorization artifact configures all required scopes for the app to interact with various Falcon services. It establishes the security boundaries and permissions needed for proper operation.

#### API Integration
The ServiceNow CMDB Table API spec is implemented as an API Integration artifact. It uses basic authorization for accessing the ServiceNow API, which can be customized during app installation to match customer environments.

![ServiceNow Settings](servicenowSettings2.png)

#### ServiceNow service account
The API integration uses Basic Authentication, so create a dedicated ServiceNow user for it rather than using `admin` or another account people log in with. Recent ServiceNow releases block Basic Authentication API calls from users who can log in to the UI, even when the password is correct. Check **Web service access only** on the user record so ServiceNow accepts its API calls, then give it read access to your CMDB access table.

Installation doesn't test these credentials, so a blocked or under-privileged account installs without errors. The problem shows up when the synchronizer workflow runs: the Table API call fails with a 401 if Basic Authentication is blocked, or a 403 if the account can't read the table. If you see `denied basic-auth API call for interactive-login user` in the ServiceNow system log, the account needs **Web service access only**, or a ServiceNow admin can grant it the `snc_basic_auth_api_access` role.

#### Collection
The application maintains synchronization state by storing checkpoint details after each sync operation. These checkpoints include the last sync time and the last updated timestamp of the most recently processed record. During subsequent synchronizations, only records updated since the checkpointed time are processed, ensuring efficient operation.

#### Function
The core processing logic is implemented in a Python function that handles records received from the ServiceNow CMDB Table API. This function efficiently creates or updates Falcon IDP Policy rules for each application name in the ServiceNow CMDB records. The function is parametrized to take ServiceNow CMDB column names and Falcon IDP Policy rule parameters as input. The function code is customizable to accommodate specific customer requirements.

#### Workflows

Workflow configuration to be done during app installation.

![Workflow settings](wfSettings.png)

##### Initialize or Reset checkpoint-LatestSysUpdatedOn
This workflow can be triggered manually to reset the checkpoint time when records need to be resynchronized from a specific point in time. The workflow is parametrized and the default checkpoint time is set to 1970-01-01 00:00:00 which can be updated before triggering this workflow.

##### ServiceNow to IDP policy rules synchronizer
This workflow serves as the main execution engine of the application, orchestrating all artifacts to perform the synchronization process. Upon completion of each run, it writes a summary record to LogScale that can be leveraged to create NG-SIEM dashboards and alerts for monitoring synchronization status.

The workflow also sends an HTML email execution summary via the SendEmail action, reporting counts of new, updated, deleted, and ignored policy rules. Workflow variables `totalNewPolicies`, `totalPoliciesUpdated`, `totalPoliciesDeleted`, and `totalIgnoredPolicies` track these totals across the run.

The function accepts two optional parameters — `hostRetiredColumn` and `userRetiredColumn` — that enable retirement detection. These fields are optional; all existing functionality works as-is without them. When configured, the function removes retired GUIDs from existing IDP policy rules and applies the following deletion logic:

- **Users retired, only hosts remain**: The entire policy rule is deleted because a rule requires both user and host entities to be valid.
- **Hosts retired, only users remain**: The entire policy rule is deleted for the same reason.
- **Both users and hosts retired**: The policy rule is deleted.
- **Partial retirement (active users and hosts still exist)**: The retired GUIDs are removed and the policy rule is updated with the remaining active entries.

![IDP Policy rules](idpPolicyRules.png)

The records written to LogScale by the app can be fetched as shown below from NG SIEM.

![NGSIEM advanced event search](ngsiemSearch.png)

## 5. Development Environment
### Development Stack
- CrowdStrike Foundry development framework
- Direct REST API integration with IDP via Function (no existing Fusion actions used)
- ServiceNow API integration

### Testing Environment
- Developed and tested against:
  - CrowdStrike Identity Protection module
  - ServiceNow CMDB standard implementation
  - Test environment with simulated access request workflows

## 6. Customization & Enhancement
### Extension Points
  - ServiceNow CMDB table structure customization
  - The application is designed to be adaptable to customer-specific CMDB structures
  - Configuration options allow mapping to custom fields and tables

### Potential Enhancements
- Enhanced dashboard for monitoring policy synchronization status
- Support for additional access types beyond the initial implementation
- Custom approval workflows

## 7. Technical Specifications
### Performance Considerations
- Initial synchronization performance depends on the volume of existing access relationships
- Ongoing synchronization designed for minimal impact on both platforms
- Recommended synchronization interval: hourly (configurable)

### Security Implementation
- Implements a restrictive security model (block all access except explicitly permitted connections)
- Requires least-privilege service accounts for both platforms
- All API communications use secure, authenticated connections
