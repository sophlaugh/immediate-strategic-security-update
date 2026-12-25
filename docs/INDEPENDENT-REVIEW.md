# Independent review of the PQC Readiness Toolkit

[Project updates](../README.md#project-updates) · [Published release and installation](RELEASE-ACCEPTANCE.md) · [Security reporting](../SECURITY.md)

**December 25, 2026** · Review scope for the toolkit and its migration records

An acceptance decision should identify the exact software revision, policy edition and evidence a reviewer examined. A passing build establishes that the automated checks ran successfully. A reviewer still needs to decide whether those checks ask the right questions.

## Public resources and potential reviewers

The organizations below publish relevant work or offer assessment services. Inclusion here implies no engagement, endorsement or certification. Confirm the proposed reviewer’s qualifications, independence and potential conflicts before assigning work.

| Organization | Suggested review | Resources |
| --- | --- | --- |
| **atsec information security** | Compare each policy rule with the cited NSA provision. Review the scope of NIAP evaluation requirements separately from acquisition and operating deadlines. | [NIAP mapping and CNSA](https://atsec.com/what-niaps-latest-cavp-mapping-means-for-cnsa-compliance/) · [Evaluation timelines](https://atsec.com/cnsa-compliance-to-be-mandatory-starting-in-2027/) · [Contact](mailto:info@atsec.com) |
| **Trail of Bits** | Review the Python implementation, evidence handling and migration acceptance tests. Ask how the reviewer would distinguish a source-code match from observed use. | [Software assurance](https://trailofbits.com/services/software-assurance/) · [Fredrik Dahlgren on cryptographic inventory](https://blog.trailofbits.com/2026/12/23/its-10-p.m.-do-you-know-what-your-crypto-is-doing/) · [Contact](https://trailofbits.com/contact/) |
| **NCC Group** | Request a separate review of how the toolkit translates cryptographic policy into software decisions and reports exceptions. | [Cryptography and encryption services](https://www.nccgroup.com/technical-assurance/cryptography-encryption/) · [Research and enquiries](https://www.nccgroup.com/research/) |

## Policy and reference answers

The [technical verification record](VERIFICATION-REPORT.md) lists the checks already run, the defects corrected and the open questions. It was prepared during development and is not independent. Work the 13 answers before reading it.

1. Record the commit, toolkit version and [policy register](../src/pqc_readiness/policy/cnsa.json) revision. Check the scope and effective dates against the [NSA advisory, Tables I and II](nsa/CSA_Immediate_Actions_Push_Toward_PQC.pdf) and the [CNSA FAQ](nsa/CSI_CNSA_2.0__FAQ_v2.2.pdf).
2. Start with the [13 fictional records](../tests/reference/utility.csv). Derive each policy status, score, priority and missing evidence independently. Record the reasoning before opening the [expected answers](../tests/reference/utility-expected.csv).
3. Reconcile every difference. Check restricted uses, unknown parameters, missing purposes and the distinction between a documented configuration and a validated deployment. Flag any local scoring judgment presented as an agency requirement.
4. Check that the technical and management registers account for every record. Confirm that the external edition withholds asset identifiers, locations and personal details.

## Migration acceptance

For the [proposed migration tracker](https://github.com/sophlaugh/immediate-strategic-security-update/pull/10), test each case below with fictional records. The disappearance of the original entry alone cannot establish successful remediation.

| Latest evidence | Expected decision |
| --- | --- |
| A replacement still requires migration under the applicable policy | Flag the unresolved work and retain the prior decision in the history. |
| The replacement, its purpose or its supporting evidence is missing | Withhold confirmation and identify the missing information. |
| The record disappears from an incomplete inventory | Keep removal unconfirmed until the scope is reconciled. |
| A previously accepted item regresses | Reopen the issue and preserve the earlier acceptance record. |
| The replacement meets the applicable requirements and has independent validation | Record the reviewer, evidence, date and scope of acceptance. |

## Review deliverable

Request a signed report naming the reviewer and the commit examined. Include the independently derived answers, test results, exceptions, unresolved findings, retest evidence and a release recommendation. Identify who has authority to accept residual risk. The repository owner makes the release decision.

Use the [security reporting process](../SECURITY.md) for sensitive findings. Keep operational inventories and customer evidence out of public issues and pull requests.
