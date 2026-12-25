# Product classification for defensive analysis

A single product can be described by several attributes. For example, an open service may run on a remote server under your control, while a closed product runs locally in a virtual machine. What matters to the system is the specific edition, the environment, and the materials available to it.

## Product and environment attributes

| Attribute | Options | What it changes for analysis |
| --- | --- | --- |
| **Source code model** | Open source, readable code under a restrictive license (source-available), closed code | Where to look for sources and under what terms they can be used |
| **Actual code access** | Full code, individual components, private repository by invitation, build only, documentation only | Which conclusions can be confirmed from the implementation. A closed internal service may give the team full code access |
| **Run location** | No running instance, locally on a workstation or in its container or VM, remotely on a server or in the cloud | Whether observations from a running instance exist. A remote server may be your own stand |
| **Who controls the environment** | Own stand, organization stand, vendor sandbox, vendor SaaS | Who controls configuration, updates, access to logs, and test data |
| **Delivery type** | Library or SDK, CLI or desktop, web application or API, plugin, container or VM image, firmware | Which artifact the system receives. A container image may contain, for example, a web application |
| **Version and edition** | Pinned release or commit, boxed edition, cloud edition with a visible build number or without one | How precisely conclusions and observations can be tied to a specific delivery |
| **Source of expected behavior** | Specification, API schema, role matrix, regression tests, manual, provided snapshots or logs | What a conclusion can be grounded in when the system has no pre-accumulated knowledge of the product |
| **Authorized scope of work** | Review of provided materials, testing of an own stand, agreed work on the organization's or vendor's test environment | Which materials and environment fall within the agreed scope. This attribute is set per task |

## Combination examples

| Example | Sources | Placement and control | Materials for the system |
| --- | --- | --- | --- |
| Repository of an open CSV library | Open source, full code | No running instance | Code, format specification, tests |
| Open issue tracker in Docker on a laptop | Open source, full code | Local own stand | Code, configuration, test roles |
| The same tracker on an own cloud VM | Open source, full code | Remote own stand | The same materials plus the deployment configuration |
| Closed corporate accounting system in an own VM | Closed code, installation package | Local own stand with permitted build | Version, manual, settings export, observations with test data |
| Company-internal API on staging | Closed code, repository available to the team | Remote organization stand | Code, API schema, and agreed stand materials |
| Cloud document-management service | Closed code, documentation available | Remote vendor environment | Public API schema, role descriptions, and settings of an own test account |

To compare system inputs, three cases are useful. An open library provides code and tests. A closed local build adds behavior observations without implementation access. A documented SaaS provides a contract and the settings of a single account. With the same report shape, it is immediately visible which conclusions the system can ground in each case.
