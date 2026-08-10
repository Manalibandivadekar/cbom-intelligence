# Ready for Quantum: Practical Steps for Cybersecurity Teams

## Source

Article: "Ready for Quantum: Practical Steps for Cybersecurity Teams"
Author: Marin Ivezic, Founder of Applied Quantum (AppliedQuantum.com); former Fortune Global 500 CISO/CTO
Published: November 1, 2021; substantially updated March 2026
https://postquantum.com/post-quantum/practical-steps-quantum/

**Important note on source type**: unlike the other documents in this knowledge base
(NIST, NSA, ETSI, BSI, TNO, Palo Alto Networks), this is a **personal/consulting-firm
blog article by a single practitioner**, not a standards body or government publication.
It is detailed and references real regulations and standards (NIST IR 8547, CNSA 2.0,
PCI DSS v4.0, etc.), but it represents one author's practitioner methodology (the
"Applied Quantum PQC Migration Framework") and opinions, not an official or
peer-reviewed source. Treat claims here (e.g., specific task counts, timeline
estimates, tool names) as one expert's practical experience, not verified fact, and
weight it lower than the NIST/NSA/ETSI/BSI documents when there's a conflict.

Text below is extracted from the live webpage (fetched in full). Site navigation,
the table-of-contents anchor-link list, social-share buttons, "Related Articles",
and footer/legal links have been removed as non-substantive. The substantive text
of the article itself has not been paraphrased or altered, only reflowed from the
page's chunked extraction into normal paragraphs.

## 1. Introduction

This article has been substantially updated from its original 2024 publication to align with the Applied Quantum PQC Migration Framework v1.1 (https://pqcframework.com/) and the significant regulatory, standards, and threat landscape developments since then. The core advice remains the same: start now, start practical, and treat this as a multi-year program. What has changed is the specificity of what "start now" looks like — and the regulatory deadlines that have transformed this from a forward-looking exercise into an urgent compliance imperative.

In cybersecurity these days it is impossible to escape the noise about quantum computing. From government agencies to industry organizations and tech bloggers, everyone seems to be weighing in on how organizations should prepare for the expected arrival of Cryptanalytically Relevant Quantum Computers (CRQC), or Q-Day — the day when quantum computing is expected to break our current cryptographic defenses.

But Q-Day as a single event is, in many ways, a misleading framing. The real threat is not a single dramatic day of reckoning but a gradual erosion of trust in the cryptographic foundations of digital infrastructure.

Since the original publication of this article, NIST has finalized its first post-quantum cryptography standards: ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for key encapsulation, ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for digital signatures, and SLH-DSA (FIPS 205, formerly SPHINCS+) for hash-based signatures. Additional algorithms — FN-DSA (formerly FALCON) and HQC — are expected to follow. These standards represent years of rigorous analysis and testing, and they have triggered a wave of regulatory activity that has transformed the urgency landscape entirely.

Yet despite near-universal awareness among cybersecurity professionals, the gap between awareness and meaningful action has barely narrowed. Every CISO I speak with now knows that quantum computing threatens their cryptographic infrastructure. What most have not done is fund a program, appoint a program manager, deploy discovery tools on their top-20 systems, or send a single PQC roadmap questionnaire to their strategic vendors.

The advice they have received — "increase awareness," "perform risk assessment," "make an inventory of your cryptography," "implement PQC" — remains frustratingly vague about the how. Although the topic of quantum technology is undeniably intriguing, from the practical perspective, the biggest challenges lie in executing thorough inventories of cryptography, sensitive data, and critical systems; mapping system dependencies and especially cryptographic interdependencies; understanding the cryptographic performance and scale requirements; and devising a realistic, risk-driven, optimal plan for quantum risk mitigation aligned with the organization's risk tolerance. These tasks demand the most time, effort, and expertise, yet they are often overlooked in industry publications.

In this article, I aim to address this gap by providing holistic, clear, actionable steps — grounded in the Applied Quantum PQC Migration Framework, a practitioner methodology born from real-world programs including one that generated over 120,000 discrete migration tasks. The guidance here is drawn from the experience of leading PQC migrations for telecoms, financial institutions, and critical infrastructure operators — organizations where cryptographic failure has consequences measured in regulatory fines, service outages, and physical safety risks.

## 2. Practical Reasons for Preparing Now

Whether CRQCs arrive in 7-8 years as the author has predicted, or in 15 years as many in the field expect, there are practical, grounded reasons organizations should start preparing now. Since the original publication of this article, several of these reasons have become dramatically more concrete.

### 2.1. Regulatory and Compliance Deadlines Are Now Set

The regulatory landscape has transformed from vague guidance into binding timelines. NIST's IR 8547 (Initial Public Draft, November 2024) proposes deprecating all quantum-vulnerable public-key algorithms after 2030 and disallowing them entirely after 2035. NSA's CNSA 2.0 mandates that new national security system acquisitions must be CNSA 2.0 compliant by 2027, with software and firmware signing using PQC by 2030 and all national security systems fully migrated by 2035. The UK's NCSC requires discovery and planning complete by 2028, high-priority migration by 2031, and full migration by 2035. Australia's ASD has set 2030 for ceasing traditional asymmetric cryptography in government systems. Canada's CCCS requires departmental PQC migration plans by April 2026. The EU Coordinated Roadmap calls for first steps — awareness, inventories, pilots — by end of 2026.

For organizations in regulated industries, PCI DSS v4.0 Requirement 12.3.3 already requires documentation and annual review of cryptographic cipher suites and protocols in use — effectively mandating the kind of cryptographic inventory that forms the foundation of any PQC migration program.

The implication: organizations starting now have somewhere between four and nine years depending on jurisdiction and system criticality. A credibly planned migration for a large enterprise requires 4 to 15 years of execution. There is no slack in the schedule.

### 2.2. The Complexity of Transition

Transitioning to quantum-resistant cryptography isn't as simple as flipping a switch, despite what some vendors might claim. It involves evaluating current cryptographic uses, understanding the quantum threat specific to those uses, and then implementing new protocols deemed secure against quantum attacks. Whole protocols and services will need to be re-engineered, because PQC typically places greater demands on devices and networks than traditional public-key cryptography. Sometimes it requires replacements of entire core critical systems that would require massive transformation programs lasting many years. This process is time-consuming and complex, requiring a gradual approach to manage risks effectively without disrupting existing operations.

This is a good moment to discuss Mosca's theorem. Named after Dr. Michele Mosca, a prominent researcher in quantum computing, this theorem indicates when to start transitioning to quantum-safe cryptography. The theorem states that if there is a non-negligible chance that the total time required to keep data secure, plus the time needed to upgrade cryptographic systems, exceeds the time until quantum computers capable of breaking current cryptography become operational, then you are already too late.

### 2.3. The Longevity of Data (HNDL Threat)

The "Harvest Now, Decrypt Later" (HNDL) scenario is a genuine and present concern. Adversaries can capture encrypted data today, store it, and wait until quantum computers are capable of breaking the encryption. For data that must remain confidential for decades — trade secrets, intelligence, medical records, financial data — the window for safely transitioning may already be closed.

### 2.4. The Integrity Threat (TNFL)

Less discussed but equally consequential is Trust Now, Forge Later (TNFL) — the integrity-side quantum threat. When CRQCs become available, adversaries will be able to forge digital signatures, compromise code-signing chains, and undermine the trust anchors that hold digital infrastructure together. For critical infrastructure operators, this means the signatures protecting safety-critical firmware could become forgeable. For financial institutions, it means the digital signatures on transactions and contracts could be repudiated. TNFL deserves at least equal attention to HNDL in your quantum risk assessment.

### 2.5. The Longevity of Digital Infrastructure

For organizations deploying long-lived digital infrastructures — critical national infrastructure, industrial control systems, long-term data storage solutions — the expected lifespan of these systems may exceed the anticipated arrival of CRQCs. Implementing quantum-resistant solutions now is critical to ensure these systems remain secure throughout their operational life. At minimum, implement them today in a way that would allow an easy swap of cryptographic modules in the future — the concept of crypto-agility.

### 2.6. Litigation and Liability Exposure

As PQC standards become established and regulatory expectations crystallize, failure to migrate creates increasing legal exposure. The first lawsuits citing failure to implement available quantum-safe protections are a matter of when, not if. Insurance companies are already beginning to ask about quantum readiness in their underwriting processes.

### 2.7. Enhancing Overall Cybersecurity Maturity

Preparing for Q-Day will require thorough audits, inventories of sensitive data, inventories of all cryptographic solutions, and updates to cybersecurity policies and systems. These efforts have many other cybersecurity and privacy benefits besides preparing for Q-Day. Cryptographic inventories routinely uncover classically vulnerable configurations — deprecated TLS versions still in production, RSA-1024 keys, expired certificates, hardcoded keys in application code — that represent real, present-day risk. This makes the inventory investment self-funding: it pays for itself in reduced classical risk before the quantum migration even begins. Framing PQC migration as the umbrella program that simultaneously addresses quantum risk, classical cryptographic hygiene, and architectural modernization consistently secures larger budgets and broader executive support.

### 2.8. Competitive Advantage

By the late 2020s, demonstrating quantum resilience will become a market signal of forward-thinking security. Government and enterprise procurement increasingly requires demonstrated quantum readiness. Organizations that can respond to "Are you quantum-ready?" with documented evidence gain competitive advantage in sales cycles, particularly in financial services, healthcare, defense, and critical infrastructure sectors.

### 2.9. Cybersecurity Talent Attraction

In a market with a shortage of skilled cybersecurity professionals, organizations that prioritize security and engage with frontier challenges attract and retain the most qualified candidates. PQC expertise is particularly scarce.

## 3. Challenges with Post-Quantum Cryptography (PQC)

One common misconception is the belief that now that NIST has released its PQC standards, implementing these new solutions will be simple and straightforward. Unfortunately, the reality is far more complex. The transition to PQC is not a plug-and-play solution; it involves a myriad of intricate challenges that organizations must navigate.

### 3.1. Algorithm Maturity and Ongoing Evolution

While NIST has finalized ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205), the PQC landscape continues to evolve. Additional algorithms like FN-DSA (formerly FALCON) and HQC are expected to be standardized. Selected algorithms may still require parameter adjustments as our understanding of quantum computing and cryptanalysis deepens. Organizations must be prepared for PQC algorithms implemented today to require updates or replacements in the future, emphasizing the need for crypto-agility.

### 3.2. Performance Challenges

One of the critical challenges that organizations often overlook is the significant increase in computational demands. ML-KEM public keys and ciphertexts are significantly larger than their RSA or ECDH equivalents. ML-DSA signatures are roughly 40 to 80 times larger than ECDSA signatures, depending on the parameter set. These larger cryptographic objects affect TLS handshake sizes (potentially causing middlebox breakage and packet fragmentation), certificate chain transmission, and storage requirements.

The cumulative impact of deploying PQC across an entire infrastructure can be substantial. Increased key sizes and computational requirements consume more bandwidth and introduce latency in network communications. This is particularly impactful for IoT devices and other resource-constrained systems. Failure to account for these factors can lead to significant slowdowns, increased operational costs, and potentially compromised security if performance issues cause organizations to revert to less secure methods.

Addressing these performance challenges requires strategic approaches such as using hybrid cryptographic schemes that combine classical algorithms with PQC algorithms, improving the efficiency of PQC implementations through code optimization and hardware acceleration, and conducting extensive performance testing in actual operating environments. An incremental approach to deployment, gradually introducing PQC algorithms, allows for monitoring performance and making necessary adjustments.

### 3.3. Implementation Complexity

Adopting PQC algorithms requires significant changes to existing cryptographic libraries and protocols, which are deeply integrated into infrastructure. Transitioning involves rewriting libraries, modifying protocols, and optimizing performance, demanding substantial code changes and rigorous testing. A phased approach, starting with pilot projects, and using hybrid cryptographic schemes can help manage these challenges.

Ensuring backward compatibility with existing systems adds another layer of complexity. Many applications and protocols are tailored to specific cryptographic algorithms, making it difficult to introduce new ones without disruption. Implementing PQC in a layered manner and using intermediary solutions like gateways can bridge the gap between classical and quantum-resistant algorithms.

### 3.4. Compliance and Regulatory Challenges

The regulatory landscape for PQC is still maturing. While NIST has finalized its algorithm standards, the broader regulatory frameworks — how different regulators will mandate migration timelines, what evidence of progress they will require, how they will handle interim periods — are still evolving. Organizations must monitor updates from regulatory bodies, participate in industry forums, and adopt flexible, crypto-agile systems that can be updated as new standards and requirements emerge.

### 3.5. Cost

Transitioning to PQC involves substantial financial investments across various domains, including new technologies, training, and infrastructure upgrades. This can be daunting for organizations with extensive cryptographic infrastructures. HSMs, PKI platforms, and other cryptographic hardware may require firmware updates or outright replacement. Training cryptographic engineers and security architects in PQC deployment is an investment that many organizations have not yet factored into their budgets.

To mitigate costs, consider aligning PQC migration with existing hardware refresh cycles, cloud migrations, and vendor contract renewals — piggy-backing on already-funded infrastructure changes is the most cost-effective approach. Adopting a phased approach, starting with pilot projects, allows organizations to spread out costs and gain practical insights.

## 4. What You Shouldn't Do

Before getting into the specifics of how to prepare, it's important to understand certain pitfalls to avoid.

### 4.1. Don't Frame It as an IT Project

The single most common failure mode is treating PQC migration as a technology project rather than an enterprise transformation program. Organizations that frame it as a project get project-level funding (one year, limited scope) and project-level authority (a mid-level manager who cannot convene business units or negotiate vendor contracts). PQC migration will touch every application, every integration, every vendor relationship, and every data store that relies on public-key cryptography. It needs a multi-year funded program with executive sponsorship and cross-functional governance. Programs that skip or underinvest in securing the executive mandate stall within 6-12 months when they hit their first resource conflict or political obstacle.

### 4.2. Don't Delegate to Vendors

Assuming "our vendors will sort this out" is the single most dangerous misconception. Vendors will update their products on their own timelines, optimizing for their own priorities. Without an internal program driving requirements, tracking commitments, and testing deployments, the organization has no control over its migration timeline. In most programs led by the author, the longest segment of the critical path runs through vendor product GA dates — not internal execution capacity. Vendor governance is not a nice-to-have; it is a program-critical workstream that must start in the first quarter.

### 4.3. Don't Rush to Lock Down Systems

Reacting hastily to doom-and-gloom articles or regulatory inquiries might lead to premature "locking down" of systems to demonstrate seriousness. Such knee-jerk reactions can disrupt day-to-day operations, especially if access to data is excessively restricted due to HNDL fears. While it's crucial to prepare, the disruption of existing cryptographic systems by quantum capabilities isn't immediate. By starting your preparations now as a structured program, you can proceed in a calm and coordinated manner.

### 4.4. Don't Wait for Perfection

You will never have a complete cryptographic inventory. You will never have perfect risk scores for every system. You will never have every vendor roadmap confirmed. The organizations that make meaningful progress embrace the principle of progressive refinement — start with what you can discover quickly, score what you can, and begin migrating the highest-priority systems while continuing discovery on the rest. The Framework's phases are logically sequential but operationally overlapping: you will be running discovery on some systems while executing pilots on others.

## 5. What You Should Do

The steps below follow the Applied Quantum PQC Migration Framework's 8-phase lifecycle, adapted as practical guidance for cybersecurity teams. They are not a substitute for the full methodology — they are a starting map for teams that need to know what to do next Monday.

### 5.1. Secure the Executive Mandate and Multi-Year Funding

Nothing happens without budget, authority, and organizational commitment. Securing support from senior leadership is the critical first step in transitioning to post-quantum cryptography — and the most common failure point.

To gain senior leadership support, it's essential to clearly articulate the urgency. The most successful programs frame the business case around four urgency drivers that are concrete and current — not speculative Q-Day predictions:

- Regulatory and compliance deadlines. The timelines described in Section 2.1 are real and approaching. Non-compliance carries financial and legal consequences. Lead with these when presenting to the board.
- HNDL and TNFL exposure for sensitive data. For organizations handling data with multi-decade confidentiality or integrity requirements, these risks are already material. Quantify this exposure for your specific data assets.
- Litigation and liability exposure. As PQC standards become established, failure to migrate creates increasing legal exposure. Frame this as risk management.
- The umbrella benefit. Demonstrate that the cryptographic inventory alone will surface and enable remediation of current classical vulnerabilities — deprecated TLS versions, weak keys, expired certificates, hardcoded credentials — that represent real, present-day risk. This makes the program self-funding before the quantum migration even begins.

Develop a compelling business case that includes cost-benefit analyses, potential risks of inaction, and projected return on investment. Show that proactive measures are not just a cost but an investment in the organization's future stability and compliance posture.

#### 5.1.1. Practical Steps for Securing the Executive Mandate

Develop a Board-Ready Briefing: Prepare a presentation that outlines the threats posed by quantum computing, the regulatory deadlines now on the calendar, the four urgency drivers, and the benefits of the umbrella program approach. Use real-world data: the 120,000-task reference from a large-scale migration, the specific regulatory timelines for your jurisdiction, and the umbrella benefits that make the investment self-funding.

Secure an Executive Sponsor: This must be the CISO, CIO, or equivalent — someone with the organizational standing to secure multi-year budget commitments and cross-functional authority. A mid-level security manager cannot drive this program. The sponsor must be able to convene business unit leaders, negotiate with procurement, and report to the board.

Build the Budget Structure for Multi-Year Commitment: A single-year budget is a recipe for failure. PQC migration is a 4-15 year program. Structure the budget to piggyback on existing hardware refresh cycles, cloud migrations, and vendor contract renewals. This is the most cost-effective approach and makes the program more politically sustainable. The budget should include tool procurement, staffing, training, and external expertise.

Establish Governance Structure: The governance model that works in practice has four layers:

- Executive Sponsor (CISO or CIO): Visible owner; clears roadblocks; briefs the board quarterly.
- Steering Committee (SteerCo): Cross-functional representation from Security, Enterprise Architecture, AppDev, Infrastructure/NetSec, PKI/Identity, Compliance/Legal, Procurement, and Business Units. Meets monthly. Must have decision authority over budget, timelines, risk acceptance, and vendor escalation — not just advisory status.
- Quantum Readiness Program Manager (QRPM): Day-to-day leader; runs the plan, risk log, and KPIs; coordinates workstreams. Reports weekly to SteerCo lead.
- Workstream Leads (one per domain) covering: Inventory & Discovery, Network & TLS/VPN, PKI & Code Signing, Applications & Platforms, Embedded/IoT/OT, Policy/Compliance/Procurement, Vendor Orchestration, and Education & Change Management.

Draft a Program Charter: A one-page charter covering purpose, scope, success criteria, decision cadence (weekly PMO, monthly SteerCo, quarterly board), and escalation path.

Conduct an Initial Scoping Assessment: Before launching full discovery, spend 2-4 weeks identifying your top 20 revenue-generating or mission-critical systems, the primary cryptographic protocols each uses, and the 5-10 vendors whose PQC readiness will most constrain your timeline. This calibrates Year 1 planning and strengthens the business case with concrete data.

### 5.2. Establish a Cross-Functional Team for Quantum Readiness

The foundational step once the mandate is secured is to assemble the cross-functional team described in the governance structure above. This team will be pivotal in navigating the technical, regulatory, and strategic challenges associated with transitioning to quantum-safe cryptographic systems.

Quantum readiness impacts multiple areas of the organization, from IT and cybersecurity to legal, compliance, and business operations. A cross-functional team brings together diverse expertise, ensuring comprehensive coverage. The team must be empowered with the authority to make decisions and implement changes across the organization without being hindered by bureaucratic obstacles.

Designate "crypto champions" — one per platform or application team — who serve as the workstream's liaison and knowledge bridge to the broader engineering community. This approach scales expertise across the organization far more effectively than centralizing all cryptographic knowledge in a small team.

#### 5.2.1. Practical Steps to Establish the Team

Define Scope and Objectives: Clearly outline the scope of the quantum readiness program, identifying specific goals (cryptographic inventory completion, hybrid pilot deployments, vendor governance establishment), deliverables, and timelines. Set measurable objectives such as: 70% Tier-1 CBOM coverage within 6 months, two hybrid pilots deployed within 9 months, top 10 vendors assessed within 12 months.

Select the Right Members: Include representatives from key departments. Ensure that the team includes subject matter experts in cryptography, PKI architecture, and relevant regulatory frameworks. Consider hiring or contracting specialized PQC expertise — this skillset is scarce and getting scarcer.

Provide Training: Invest in a tiered training approach: executive education (1 day) for SteerCo and senior leadership; PQC foundations (3-5 days) covering algorithm overview, hybrid deployment, CBOM, and risk assessment for all workstream participants; deep technical training (ongoing) with hands-on lab exercises for security engineers and architects.

Develop a Detailed Action Plan: Create a detailed project plan with specific steps, timelines, milestones, and risk mitigation strategies. Use the 90-Day Quick Start template from the Framework (see Section 7) as the foundation.

### 5.3. Launch an Awareness Campaign on Quantum Computing

Once the project team is set up, launch an enterprise-wide awareness campaign. While quantum awareness has improved significantly since 2024, many organizations still suffer from misunderstandings that can derail the program — particularly the belief that "this is a vendor problem" or that migration will be a straightforward algorithm swap.

Balance the Narrative: Avoid focusing solely on fear, uncertainty, and doubt. While it's important to discuss the challenges, it's equally important to highlight the umbrella benefits — the cybersecurity improvements, compliance artifacts, and operational efficiencies the program will deliver regardless of when CRQCs arrive.

Tailor Communication Strategies: Develop targeted messages for different stakeholder groups:

- Board and Executive Management: Focus on regulatory deadlines, litigation risk, and the program's self-funding nature through classical vulnerability discovery.
- IT and Security Teams: Provide detailed information on the NIST-standardized algorithms (ML-KEM, ML-DSA, SLH-DSA), the hybrid deployment approach, and the practical challenges of migration (handshake sizes, HSM constraints, middlebox breakage).
- Development Teams: Emphasize the crypto-agility architecture principles — no direct algorithm calls in application code, algorithm selection driven by configuration, automated certificate lifecycle management — and how these will be integrated into CI/CD pipelines.
- General Staff: Create accessible materials explaining the basics and the broader implications for the organization.

Involve External Experts: Given the complexity of quantum computing, engaging external experts for training sessions and insights remains valuable.

Promote a Culture of Continuous Learning: Encourage ongoing curiosity about emerging technologies. Offer incentives for employees to participate in training programs and stay informed about the latest developments in quantum computing and cybersecurity.

#### 5.3.1. Practical Steps to Launch an Awareness Campaign

Define Objectives and Audience: Clearly define the goals — educating employees about quantum computing fundamentals, explaining risks and opportunities, and preparing the organization for the transition. Segment the audience: executives, IT staff, security teams, development teams, and general employees.

Develop Educational Content: Develop a range of materials including whitepapers, articles, infographics, videos, and presentations covering: basics of quantum computing; the HNDL and TNFL threats in concrete business terms; the NIST-standardized PQC algorithms (ML-KEM, ML-DSA, SLH-DSA) and what they mean for the organization; and the regulatory deadlines now on the calendar.

Tailor Communication Strategies: Provide high-level briefings for executives focusing on regulatory deadlines, litigation risk, and the umbrella program benefits. Conduct detailed technical workshops for IT and security teams explaining hybrid deployment, CBOM construction, and infrastructure challenges. Organize interactive sessions for general staff.

Utilize Multiple Communication Channels: Publish articles and updates on the company intranet and through internal newsletters. Send targeted email campaigns. Host live webinars and workshops with Q&A sessions.

Engage External Experts: Host guest speakers from academia, industry, and cybersecurity organizations.

Monitor and Evaluate Effectiveness: Implement feedback mechanisms such as surveys and polls. Monitor participation rates in webinars, workshops, and training activities.

Maintain Momentum: Provide regular updates on quantum computing advancements and organizational plans. Offer ongoing learning opportunities.

### 5.4. Engage External Parties for Knowledge Sharing and Collaboration

Quantum computing and PQC represent fields where the pace of development requires active engagement with the external ecosystem.

Stay Informed on Standards Development: Monitor updates from NIST (including IR 8547 and SP 1800-38), NSA/CNSA 2.0, ETSI, ENISA, and ISO. Subscribe to newsletters, attend webinars, and participate in public comment periods.

Collaborate with National Cybersecurity Agencies: Establish liaison relationships with your local national cybersecurity agencies (NCSC UK, CISA, BSI, ANSSI, ACSC, etc.). These agencies are increasingly publishing sector-specific quantum readiness guidance.

Join Industry Groups and Consortia: Groups focused on quantum-safe security — such as the ETSI Quantum-Safe Cryptography Working Group, the PQCC, the PKI Consortium PQCMM, the GSMA Post-Quantum Telco Network Task Force, and sector-specific ISACs — provide access to collaborative opportunities, shared best practices, and early visibility into emerging requirements.

### 5.5. Prepare Your Third Parties for the Arrival of CRQC

The reality is that the majority of companies will not start preparing in a timely manner. If your organization begins its preparations now, a significant portion of your risk exposure will come through your third parties — providers of services, software, and infrastructure that are deeply embedded and interlinked with your systems. This is important enough that the Framework dedicates an entire phase (Phase 7) to vendor and supply chain governance.

#### 5.5.1. Practical Steps for Preparing Your Third Parties

Communicate Early and Clearly: Send formal communications to third-party vendors and partners, informing them about your quantum readiness initiatives.

Send PQC Roadmap Questionnaires to Strategic Vendors: For your top 10-20 critical vendors, send structured questionnaires asking for: their PQC migration roadmap with specific GA dates; which NIST-standardized algorithms they plan to support (ML-KEM, ML-DSA, SLH-DSA); their hybrid deployment strategy; their FIPS 140-3 validation plans; and whether they can provide CBOM-compatible documentation of their cryptographic implementations. Start this in the first quarter — do not wait for CBOM completion.

Incorporate Quantum Readiness in Contracts: Update contracts and SLAs to include clauses requiring third parties to adhere to quantum-safe practices, specify timelines and milestones for PQC transition, and commit to providing ongoing cryptographic transparency. Add PQC and crypto-agility requirements to all new RFPs and contract renewals immediately.

Classify Vendors by PQC Criticality: Identify which vendors' products sit on the critical path for your Tier-1 and Tier-2 system migration. Classify them as "Strategic Blocking" (on the critical path, no PQC support yet), "Strategic Enabling" (PQC support planned/available, needed for migration), or "Non-Critical" (migration timeline not constrained by this vendor).

Monitor and Review Progress: Establish mechanisms for regular monitoring of vendor PQC readiness: monthly tracking for strategic blocking vendors, quarterly for others. Report vendor status to SteerCo as a standing agenda item.

### 5.6. Perform Cryptographic Inventory

Performing a thorough cryptographic inventory remains your most important preparation step. However, it is often portrayed as a straightforward task, when in reality, it is a complex and lengthy exercise that requires extensive technical knowledge and coordination across the organization. Major organizations should plan for this step alone to take one to two years of dedicated team effort for comprehensive coverage.

Cryptographic inventory tool vendors may imply that their tools provide a complete solution. While these tools are invaluable, they can never provide a 100% inventory on their own. A holistic approach combining tools, manual audits, and continuous monitoring is necessary.

Important: Rather than attempting to discover everything simultaneously — which is the most common cause of inventory paralysis — use a risk-driven scoping approach. Identify your Tier-1 systems using existing organizational knowledge (revenue data, business impact assessments, architecture diagrams) and focus initial discovery there. This approach, aligned with the Minimum Viable CBOM model described in Section 5.7, concentrates initial discovery where risk concentrates, delivering actionable inventory quickly.

#### 5.6.1. Cryptographic Inventory Tools

There are a number of very useful tools on the market. Some of the most well-known ones include (in no particular order, and without endorsement): SandboxAQ AQtive Guard; IBM Quantum Safe Explorer; Infosec Global AgileSec Analytics; Keyfactor The Crypto-Agility Platform. The tooling landscape has matured significantly since 2024, but the fundamental principle remains: no single tool provides complete visibility.

When selecting automated tools, ensure they offer coverage across as many of these capabilities as possible:

Passive Network Traffic Monitoring: The tool should passively monitor network traffic to identify encrypted communications (TLS/SSL, IPsec, SSH). This maps out where cryptographic functions are utilized across the network — corresponding to Layer 1 (Infrastructure Cryptography) in the Minimum Viable CBOM model.

Runtime Application Monitoring: The tool should monitor applications at runtime to detect calls to known cryptography APIs, identifying dynamically loaded libraries and cryptographic operations not evident in static code analysis.

Filesystem Scanning: Comprehensive filesystem scanning to locate DLLs and other libraries known to contain cryptographic functions.

Source Code Analysis: Thorough review of all accessible source code to identify uses of cryptography, including scanning for known cryptographic libraries, functions, and custom implementations. Can reveal hard-coded keys or deprecated algorithms.

Deep Binary Analysis: Analysis of compiled binary code for embedded cryptographic operations. Particularly useful for proprietary software or third-party applications where source code is not available — corresponding to Layer 4 (Embedded/Third-Party Cryptography) in the Minimum Viable CBOM model.

Database Scanning: Capabilities to scan databases for cryptographic usage, such as encrypted columns or fields and cryptographic functions within stored procedures.

Memory Dump Analysis: Capability to analyze memory dumps to detect cryptographic keys, algorithms, and operations in use during runtime.

While automated tools play a crucial role, they have significant limitations. They often fall short in uncovering non-standard or deeply embedded implementations, custom cryptographic algorithms, proprietary encryption methods, or cryptographic functions embedded within obscure code paths.

#### 5.6.2. Approach

To overcome these challenges, adopt a comprehensive approach combining automated tools with manual methods. Run three parallel discovery tracks, coordinated through integrated governance:

Track A — Cryptographic Discovery: Identifies where and how cryptographic functions are implemented. Uses automated tools plus manual investigation.

Track B — Sensitive Data Discovery: Identifies, classifies, and catalogs all sensitive data. Essential for prioritization — without knowing the sensitivity of data protected by a cryptographic implementation, you cannot prioritize effectively.

Track C — Systems and Assets Discovery: Catalogs and classifies all hardware and software assets, providing visibility into IT and OT infrastructure and helping prioritize migration based on system criticality.

These three tracks use different tools and methodologies but must be integrated — the intersection of cryptographic vulnerability, data sensitivity, and system criticality is what drives intelligent prioritization in the risk scoring phase.

#### 5.6.3. Practical Steps for Performing Cryptographic Inventory

Preparation and Planning: Define scope encompassing servers, databases, applications, network devices, IoT devices, cloud environments, and third-party systems.

Deploy Automated Discovery: Deploy automated tools to monitor networks, analyze filesystems, capture runtime calls to cryptographic functions, and scan source code. Configure tools for your highest-priority systems first.

Supplement with Manual Investigation: Perform manual code reviews to uncover non-standard or deeply embedded cryptographic uses.

Utilize Dependency Analysis Tools: Trace and document dependencies between software components.

Integrate with Configuration Management Databases (CMDBs): Integrate cryptographic inventory data with existing CMDBs.

Deploy a Cryptographic Management Platform: Consider deploying a platform to centralize management and monitoring of cryptographic keys, certificates, and algorithms.

Establish Continuous Monitoring: Discovery is not a phase that "completes" — it is a permanent operational capability.

Conduct Regular Audits: Perform regular audits (quarterly recommended) to verify accuracy and ensure compliance.

### 5.7. Build a Cryptographic Bill of Materials (CBOM)

The Cryptographic Bill of Materials transforms raw inventory data into a structured, queryable, standardized record that serves as the single source of truth for all subsequent phases — risk scoring, pilot scoping, migration tracking, and audit evidence.

Begin CBOM work concurrently with discovery — not after discovery is "complete." Define the CBOM schema and tooling in the first weeks so that discovery data flows directly into a structured format from the start. This is critical for avoiding the most common CBOM mistake: treating it as something you build once discovery is done.

#### 5.7.1. The Minimum Viable CBOM Model

The conventional approach to CBOM — attempting to catalog every cryptographic function call in every system before proceeding — is a completeness trap that delays migration indefinitely. The Minimum Viable CBOM model takes an architecture-first approach organized in four layers:

Layer 1 — Infrastructure Cryptography: TLS, SSH, and IPsec configurations on load balancers, reverse proxies, VPN concentrators, and network devices. Discoverable through network scanning and configuration review. Represents the largest HNDL attack surface and is the most amenable to hybrid deployment. Achieve comprehensive coverage here first — weeks to months.

Layer 2 — Platform Cryptography: Cryptographic services provided by platforms, frameworks, and middleware — cloud KMS, HSMs, certificate authorities, identity providers, service mesh mutual TLS. Achieve comprehensive coverage alongside Layer 1.

Layer 3 — Application Cryptography: Cryptographic operations in application code — encryption of data at rest, digital signature generation/verification, token creation, custom protocol implementations. Requires code scanning and runtime analysis. Achieve targeted coverage for high-risk applications — months.

Layer 4 — Embedded/Third-Party Cryptography: Cryptographic implementations in vendor products, firmware, IoT devices, and OT systems where the organization has no source code access. Requires vendor documentation review, binary analysis, or acceptance of incomplete visibility. Manage through vendor governance (Section 5.16).

Use CycloneDX format — the de facto standard for CBOM, with native support for cryptographic asset types including algorithms, certificates, keys, protocols, and dependencies. Each CBOM entry should capture at minimum: component identifier, algorithm OID, key size, protocol context, implementation (library + version), certificate reference, data classification, quantum vulnerability status, migration status, owner, and vendor dependency flag.

#### 5.7.2. Practical Steps for Building the CBOM

Select Format and Tooling: Adopt CycloneDX. Decide where the CBOM will live — a dedicated tool, CMDB extension, version-controlled repository, or purpose-built database.

Populate from Inventory Data: Map discovery data into CBOM records. Import automated discovery results using tool-native exporters or CBOMkit. Cross-reference with SBOM data to establish library dependency chains.

Integrate into Operational Processes: The CBOM must be a live, queryable data set — not a static document. Integrate into CI/CD pipelines, change management (CAB reviews include CBOM impact assessment), vendor onboarding, and audit/compliance.

Establish Freshness Governance: Define update triggers: new system deployment, library version update, certificate renewal, quarterly full scan, vendor product update, algorithm deprecation notice.

Link to SBOM: The CBOM gains significant value when linked to Software Bill of Materials data, because SBOM reveals the dependency chains through which cryptographic libraries propagate. A vulnerable algorithm in a widely-shared library affects every application that depends on it.

### 5.8. Assess Cryptographic Vulnerabilities

After completing the initial inventory and CBOM population, assess the vulnerabilities of these cryptographic systems.

Cryptographic Health Check: Examine algorithms in use (flag those vulnerable to quantum attacks: RSA, ECC, DH for Shor; note that AES-256 is weakened by Grover but likely remains adequate). Assess key lengths. Evaluate protocol configurations for deprecated or insecure settings.

Static and Dynamic Code Analysis: Use both approaches to identify cryptographic functions and assess their security.

Configuration Audits: Perform detailed audits of cryptographic configurations across all systems and applications.

Cryptographic Penetration Testing: Simulate attacks to uncover weaknesses not evident through static analysis.

Store and Integrate Results: Assessment results should be stored in the CBOM itself — each CBOM entry's quantum vulnerability status, migration status, and migration feasibility fields should be updated as assessments complete.

### 5.9. Perform Sensitive Data Discovery and Classification

This process involves identifying, categorizing, and understanding the sensitivity of data within the organization. When combined with the CBOM, it enables more effective and prioritized planning for PQC migration.

Different types of data carry varying levels of sensitivity: PII, financial records, intellectual property, health records, and national security information. Beyond sensitivity, the value of data to potential attackers and its required confidentiality lifetime should be assessed — data that must remain confidential for 10+ years is at higher HNDL risk than data with short-lived value.

#### 5.9.1. Practical Steps for Sensitive Data Discovery and Classification

Define Data Sensitivity Criteria: Establish criteria for different levels of sensitivity (e.g., Public, Internal, Confidential, Restricted). Include a confidentiality lifetime dimension.

Conduct Data Discovery: Use automated data discovery tools to scan databases, file systems, cloud storage, and endpoints for sensitive data.

Classify and Tag Data: Tag and label data according to sensitivity and classification criteria.

Link to CBOM: Ensure that data classification results are linked to corresponding CBOM entries.

### 5.10. Perform Critical Systems and Assets Discovery and Classification

This process involves identifying, cataloging, and understanding the roles and criticality of all IT and OT assets. When combined with the CBOM, it enables prioritized migration planning.

The classification should consider not just the asset's current role but its position in the organization's critical path — assets that many other systems depend on may warrant earlier migration even if they are not individually the most sensitive.

#### 5.10.1. Practical Steps

Define Asset Classification Criteria: Develop criteria based on criticality, role, data handled, and number of dependent systems.

Conduct Asset Discovery: Use automated asset management tools to scan the network and identify all connected devices and software.

Classify and Link: Tag assets according to classification criteria. Link to corresponding CBOM entries so that risk scoring can incorporate system criticality.

### 5.11. Keep Inventories Up to Date

Once comprehensive inventories are established, maintaining them is essential. Continuous updates ensure the organization remains aware of new vulnerabilities, changes in data sensitivity, and modifications in system configurations.

#### 5.11.1. Practical Steps to Maintain Up-to-Date Inventories

Continuous Monitoring: Implement tools configured to provide real-time updates and alerts for any changes.

Regular Audits: Plan quarterly audits coordinated across all three inventory categories.

Integration with Change Management: Integrate inventory updates into the change management workflow — the CAB should review CBOM impact for every change.

CI/CD Pipeline Integration: New deployments should automatically generate or update CBOM entries. Block deployments that introduce quantum-vulnerable algorithms without documented justification and migration plan.

Collaboration and Feedback: Facilitate regular meetings between IT, cybersecurity, compliance, and business units to discuss inventory updates.

### 5.12. Perform Risk Assessment and Prioritize for Remediation

With the CBOM populated, sensitive data classified, and systems and assets cataloged, conduct a comprehensive risk assessment — the Quantum Readiness Assessment (QRA).

This is where the program transitions from "what do we have?" to "what do we do first?" — and where organizational politics often intrude. A structured, transparent scoring model depoliticizes this conversation by replacing opinion with defensible, repeatable criteria.

#### 5.12.1. The Five-Dimension Risk Scoring Model

The Framework uses five core scoring dimensions:

Data Sensitivity: How sensitive is the data protected by this cryptographic implementation? Data with multi-decade confidentiality requirements scores highest for HNDL risk.

Cryptographic Vulnerability: How exposed is this specific algorithm and key size to quantum attack? RSA and ECC key exchange are Shor-vulnerable (highest score). AES-128 is weakened by Grover (moderate). AES-256 is weakened but likely remains adequate (lower). Already-PQC algorithms (lowest).

Exposure to Interception: Is this system internet-facing, in a semi-trusted zone, or fully isolated?

Migration Difficulty: Can this be migrated with a configuration change, or does it require a full system replacement?

Regulatory and Compliance Urgency: Does a specific regulation or mandate set a deadline for this system? Systems in scope for CNSA 2.0, NCSC UK timelines, or PCI DSS 12.3.3 score higher.

#### 5.12.2. Practical Steps for Risk Assessment and Prioritization

Evaluate Cryptographic Vulnerabilities from CBOM Data, integrate data sensitivity, review system criticality, map network exposure, assess regulatory urgency, evaluate existing controls, then score and rank. Tier systems into priority groups: Tier-1 (migrate first — highest risk × most feasible), Tier-2 (migrate next), Tier-3 (migrate later), and Tier-4 (accept risk or defer). Validate the QRA with the Steering Committee for review and approval.

### 5.13. Develop Your Cryptographic Strategy and Multi-Year Roadmap

With the prioritized migration backlog in hand, develop a comprehensive cryptographic strategy and multi-year roadmap. A prioritized backlog tells you what needs to happen and in what order. The roadmap tells you when it will happen, who will do it, what it will cost, and what it depends on. Most PQC migration timelines are constrained not by internal execution capacity but by vendor readiness, hardware refresh cycles, regulatory deadlines, and the availability of scarce cryptographic engineering skills.

#### 5.13.1. Understanding Risk Mitigation Options

Not every system can or should be migrated directly to PQC immediately. Categorize systems into remediation buckets:

Direct PQC Upgrades: For systems where cryptographic modules are easily upgradeable.

Hybrid Cryptographic Deployment: Combining classical and PQC algorithms so that security depends on the strength of both. This is the responsible default for production deployments (Section 5.14).

Strengthening Surrounding Controls: Network segmentation, enhanced access controls, and improved monitoring can reduce risk around a vulnerable system.

Tokenization: Replacing sensitive data with tokens that retain essential information without exposing actual data.

PQC-Aware Key Wrapping for Data at Rest: For archived data already encrypted with quantum-vulnerable key exchange, implement PQC-aware key-wrapping layers rather than re-encrypting entire data stores.

Vendor-Dependent Systems: For systems where migration depends on the vendor delivering PQC support, the strategy is engagement, leverage, and bridging patterns (Section 5.16).

Critical Legacy System Replacement: For systems where no other remediation is viable, complete replacement may be the only option; planning must start as early as possible.

#### 5.13.2. Practical Steps for Strategy Development and Roadmap

Assess budget and risk appetite; categorize systems into remediation buckets; evaluate interdependencies (map dependency chains — a cryptographic library used by 50 applications creates a single migration task with 50-fold impact); align to refresh cycles; define the 90-Day Quick Start and Year-1 Plan (Section 7); build the multi-year roadmap (5-year plan with annual milestones and critical path identification, with contingency triggers); define milestone gates; and manage the roadmap as a living instrument, revised quarterly.

### 5.14. Execute Pilots and Begin Migration

Start with hybrid cryptography — it is not optional. Hybrid cryptographic deployment combines classical algorithms with PQC algorithms so that security depends on the strength of both. This provides defense in depth: if a PQC algorithm is found vulnerable, the classical algorithm still protects the data, and vice versa.

For TLS key exchange, hybrid ML-KEM-768 combined with X25519 is the default starting point for most enterprises. For digital signatures, ML-DSA-65 (for general signatures) and SLH-DSA-128s (for scenarios requiring conservative, hash-based security at the cost of larger signatures) should be evaluated. Note that SLH-DSA is not part of CNSA 2.0 — ML-DSA-87 is the designated general CNSA 2.0 signature algorithm, with LMS/XMSS permitted for specific applications.

#### 5.14.1. Designing Effective Pilots

Every pilot should be designed to produce evidence for production scaling, not just prove that the technology works in a lab. The Framework recommends starting with two pilots: one TLS and one VPN. Define success criteria in advance; measure performance impact, compatibility findings, and operational complexity; document reusable migration patterns (a "playbook" for TLS hybrid, VPN hybrid, mTLS hybrid, code signing hybrid); and plan for a tested rollback procedure.

#### 5.14.2. Defense-in-Depth Measures

PQC is necessary but not sufficient. While PQC migration progresses, deploy complementary defenses:

- AES-256 as the default symmetric cipher everywhere. Grover's algorithm halves AES key strength, making AES-128 the quantum equivalent of 64-bit security. AES-256 provides 128-bit quantum security.
- Aggressive network segmentation to limit HNDL interception scope.
- Tokenization of sensitive data to reduce the cryptographic attack surface.
- Shorter key lifetimes and automated rotation.
- Ephemeral key exchange (forward secrecy) wherever possible. TLS 1.3 makes ephemeral key exchange mandatory; ensure TLS 1.2 configurations use DHE or ECDHE cipher suites exclusively.
- PQC-aware key wrapping for archived data.

### 5.15. Tackle Infrastructure Modernization

PQC migration is not a drop-in algorithm swap. Pilot results from Section 5.14 are the primary input for infrastructure modernization scoping — each pilot reveals which middleboxes fail, which HSMs need PQC key support, which network paths cannot handle hybrid handshake sizes, and which PKI components require modernization.

Plan for larger cryptographic objects. ML-KEM public keys and ciphertexts are significantly larger than their classical equivalents; ML-DSA signatures are roughly 40 to 80 times larger than ECDSA signatures. This causes:

- TLS handshake sizes to increase dramatically, triggering middlebox breakage, TCP fragmentation, and increased handshake latency.
- Certificate chain sizes to grow substantially.
- HSM and KMS constraints — many existing HSMs cannot handle PQC key sizes or algorithms without firmware updates or hardware replacement; FIPS 140-3 validated PQC modules are beginning to appear but are not yet universally available; HSM procurement lead times alone can add 6-12 months to the timeline.

Conduct performance testing in your actual operating environment — not vendor benchmarks. Plan infrastructure upgrades (HSM replacement, PKI modernization, middlebox upgrades, network capacity expansion) as explicit roadmap deliverables with their own timelines, budgets, and dependencies.

### 5.16. Govern Your Vendors

For most organizations, vendor dependencies constrain the migration timeline more than any internal factor. Organizations that start vendor engagement in Year 2 instead of Q1 Year 1 discover too late that their timeline is vendor-constrained.

#### 5.16.1. Vendor Classification and Assessment

Classify vendors using a structured matrix: Strategic Blocking (on the critical path, no PQC support yet — require executive-level escalation and maximum contractual leverage), Strategic Enabling (PQC support planned/available — require ongoing monitoring), Non-Critical (standard engagement and periodic assessment).

#### 5.16.2. Practical Steps for Vendor Governance

Send PQC Roadmap Questionnaires in Q1 Year 1 to your top 10 strategic vendors. Update procurement language immediately (add PQC and crypto-agility requirements to all new RFPs and contract renewals). Track vendor commitments formally (monthly for strategic blocking vendors, quarterly for others; maintain a vendor PQC scorecard). Deploy bridging patterns for vendor-blocked systems (overlay encryption, network-level hybrid wrappers, gateway-based PQC termination). Escalate strategically through your executive sponsor for strategic blocking vendors. Don't forget open-source dependencies — track PQC support in critical open-source cryptographic libraries (OpenSSL, BoringSSL, AWS-LC, liboqs).

### 5.17. Build Crypto-Agility as a Permanent Capability

The ultimate destination of PQC migration is not "we swapped RSA for ML-KEM." It is crypto-agility — the organizational and technical capability to change cryptographic algorithms routinely, without the kind of multi-year crisis program that current architectures require.

Marin's Law on Crypto-Agility: "The effort required to change cryptography in a system is inversely proportional to the agility built into that system from the start." Formally: Y ≈ K / A, where Y is the migration effort, K is the complexity of the cryptographic estate, and A is the agility level.

PQC algorithms will eventually need replacement too — cryptographic algorithms have limited lifespans. SHA-1, MD5, DES, 3DES, SSL, and early TLS all fell to attacks or obsolescence.

#### 5.17.1. Crypto-Agility Architecture Principles

In practice, crypto-agility means: no direct algorithm calls in application code (use cryptographic providers/adapters that abstract algorithm selection); algorithm selection is configuration-driven; dual-stack capability during transition (negotiate both classical and PQC algorithms simultaneously and gracefully degrade); automated certificate and key lifecycle management; algorithm changes tested in CI/CD like any code change; and continuous monitoring of cryptographic posture (detecting algorithm drift and non-compliant deployments).

### 5.18. Hybrid and Interim Strategies for Protecting Data Against Quantum Threats

While the NIST PQC standards are now finalized and hybrid deployment is the recommended production approach (Section 5.14), some organizations may not be ready to deploy PQC algorithms across all systems immediately. These complementary strategies should be considered as additional layers of defense during the transition, not as alternatives to PQC migration.

#### 5.18.1. Hybrid Cryptographic Schemes

Hybrid cryptographic schemes combine classical and quantum-resistant algorithms to provide defense in depth. For instance, a hybrid scheme combines X25519 (classical) with ML-KEM-768 (quantum-resistant) for key exchange, so the shared secret derives from both algorithms. Even if the PQC algorithm were found vulnerable, the classical algorithm still protects the session, and vice versa.

Hybrid schemes are particularly suitable for securing long-term data, high-value transactions, and the extended transition period toward full PQC adoption. Challenges include increased complexity, performance overhead, compatibility issues (middlebox breakage is one of the most commonly encountered issues in pilot deployments), and key management for multiple algorithms.

##### 5.18.1.1. Practical Steps to Implement Hybrid Cryptographic Schemes

Choose appropriate algorithms (X25519 + ML-KEM-768 for TLS key exchange; ML-DSA-65 paired with ECDSA-P256 or Ed25519 for signatures); design the key exchange protocol (typically handled by the TLS library in modern OpenSSL/BoringSSL/AWS-LC); combine keys securely with a KDF; integrate into existing systems (updating TLS libraries, load balancer/reverse proxy configurations, validating middlebox handling); optimize performance; and rigorously test and validate in a production-mirror environment with real client populations and middlebox configurations.

#### 5.18.2. Retained Shared Secrets

Retained shared secrets, leveraging concepts from protocols like ZRTP (Zimmermann Real-time Transport Protocol), rely on pre-shared information known only to the communicating parties. Unlike PKI-derived keys, retained shared secrets are not exchanged over potentially insecure channels and remain secure even against quantum adversaries.

ZRTP is an example: it establishes a secure channel combining Diffie-Hellman key exchange with retained shared secrets, using short authentication strings (SAS) to verify integrity, and retains shared secrets between sessions to strengthen subsequent key exchanges. Security benefits include forward secrecy, resistance to man-in-the-middle attacks, and enhanced security in subsequent sessions.

##### 5.18.2.1. Retained Shared Secrets: Viable Complementary Measure?

This approach provides immediate security enhancement without requiring a complete infrastructure overhaul, but imposes a stateful architecture requiring secure storage of pairwise shared secrets. It is best suited for environments with a limited, stable number of peers (closed networks, long-term business partners, remote offices) rather than open, large-scale systems with numerous dynamic connections.

##### 5.18.2.2. Practical Steps to Implement Retained Shared Secrets

Establish secure initial communication to exchange shared secrets (generated with a high-entropy RNG or QRNG); store shared secrets securely (HSM, secure enclave); integrate shared secrets into key derivation using a robust KDF (e.g., HKDF); implement stateful systems; limit the set of peers; regularly rotate shared secrets; monitor and audit usage; and educate and train staff on secure key management procedures.

#### 5.18.3. Ephemeral Key Exchange

Ephemeral key exchange generates temporary keys for each session, discarded afterward, providing forward secrecy. TLS 1.3 makes ephemeral key exchange mandatory. Many organizations still have TLS 1.2 configurations using static RSA key transport, which provides no forward secrecy and is particularly vulnerable to HNDL attacks. While ephemeral key exchange does not itself provide quantum resistance (the underlying DH/ECDH remains vulnerable to Shor's algorithm), it significantly reduces the HNDL exposure window compared to static key exchange.

##### 5.18.3.1. Practical Steps to Implement Ephemeral Key Exchange

Audit current TLS configurations for static RSA key exchange (highest-priority upgrade targets); configure TLS for ephemeral key exchange (DHE/ECDHE cipher suites for TLS 1.2; TLS 1.3 is mandatory); configure SSH for ephemeral key exchange (diffie-hellman-group-exchange-sha256, curve25519-sha256); configure IPsec/VPN for ephemeral key exchange (modern DH groups); discard ephemeral keys after use; maintain key management practices; and monitor implementations for anomalies.

#### 5.18.4. Split Key Encryption

Split key encryption (secret sharing) divides a cryptographic key into multiple parts distributed among different parties, so no single entity holds the complete key. Shamir's Secret Sharing splits a secret into n parts such that any k parts (the threshold) can reconstruct it; Blakley's Scheme is an alternative using geometric intersections. Challenges include added complexity, robust key management requirements for distributing shares, and performance overhead from splitting/reconstruction.

##### 5.18.4.1. Practical Steps to Implement Split Key Encryption

Choose a secret sharing scheme (Shamir's Secret Sharing is most widely used); define parameters (threshold k and total shares n, e.g. a 3-of-5 scheme); generate key shares (choose a prime p larger than the secret, construct a degree k-1 polynomial with the secret as the constant term, evaluate at n points); distribute shares securely (encrypted transfer or physically transported media to geographically separated secure locations); store shares securely (HSMs or secure enclaves); reconstruct the key via Lagrange interpolation when needed in a secure execution environment; and regularly rotate and audit key shares.

These interim and complementary strategies are not substitutes for full PQC migration — they are additional layers of defense during the multi-year transition. The ultimate goal remains migrating to NIST-standardized PQC algorithms and building crypto-agility as a permanent organizational capability.

## 6. Sector-Specific Considerations

The core methodology above applies universally, but specific sectors face additional constraints that shape how the steps are executed.

### 6.1. Financial Services

Financial services face the densest regulatory overlay of any sector. PCI DSS v4.0 Requirement 12.3.3 already mandates documentation and annual review of cryptographic cipher suites and protocols in use. DORA (Digital Operational Resilience Act) imposes supply chain security requirements that directly intersect with PQC vendor governance. National regulators — OCC and Federal Reserve in the US, ECB in Europe, MAS in Singapore, HKMA in Hong Kong — are all developing or have published quantum readiness expectations.

Payment processing systems present some of the most intricate CBOM challenges, spanning HSM-protected PIN blocks, session keys for inter-institution communication, message authentication codes for settlement messages, and TLS connections between processing nodes. A mobile banking transaction's cryptographic operations span the mobile device, the bank's API gateway, multiple backend services, card network interfaces, and inter-bank settlement systems.

The TNFL threat deserves particular attention: digital signatures on transactions, contracts, and regulatory filings could be forged or repudiated once CRQCs are available. Non-repudiation is a foundational requirement for financial markets, and the integrity-side quantum threat may prove even more disruptive than the confidentiality-side threat.

Financial institutions should add a "regulatory density" dimension to the risk scoring model, reflecting the number and stringency of overlapping regulatory requirements applicable to each system.

### 6.2. Telecommunications

Telecommunications operators face unique challenges. 3GPP and O-RAN Alliance specification dependencies determine which cryptographic changes the operator can make unilaterally and which require specification changes through the standards body — a process that can take years.

A modern 5G call's cryptographic stack involves multiple protocol layers, multiple trust domains, and massive scale: millions of SIM/eSIM credentials, thousands of base stations with IPsec tunnels, hundreds of core network elements with mutual TLS, and dozens of roaming/interconnect interfaces with partner operators. Migrating roaming/interconnect interfaces requires bilateral or multilateral coordination — an operator cannot unilaterally change cryptography on a roaming interface.

The concentration of infrastructure vendors (Ericsson, Nokia, Huawei) makes vendor governance particularly critical for telecoms. Telecommunications organizations should add "standards dependency" and "multi-operator coordination" dimensions to their risk scoring model.

### 6.3. Critical Infrastructure and OT

Critical infrastructure operators with significant OT environments face a fundamentally different set of constraints. The defining characteristic of OT environments is that cryptographic failure can cause physical harm.

OT systems (SCADA, PLCs, RTUs) often have 15-25 year lifecycles with no update mechanism. Safety constraints require any cryptographic change to go through safety case re-certification (IEC 61508, IEC 61511, ISA 84). Active scanning of OT networks can cause operational disruptions.

The TNFL threat is particularly urgent for OT: a forged firmware signature on a safety instrumented system (SIS) could disable safety interlocks; a compromised VPN key on a SCADA link could enable unauthorized control commands to a dam, gas pipeline, or power grid substation. Gateway-based PQC termination at the OT/IT boundary is typically the pragmatic starting point. OT engineering and process safety must have co-equal status with IT security on the SteerCo.

### 6.4. Government and Defense

Government and defense is the one sector where PQC migration is not optional — it is mandated with hard deadlines. CNSA 2.0 mandates new national security system acquisitions be CNSA 2.0 compliant by 2027; software/firmware signing must use PQC by 2030; networking equipment must exclusively use CNSA 2.0 by 2030; web/cloud/OS platforms by 2033; and all NSS including custom and legacy systems fully migrated by 2035.

In the US, NSM-10 directed federal agencies to inventory cryptographic systems and develop migration plans; OMB M-23-02 required agencies to submit inventories of quantum-vulnerable systems. Similar mandates exist in the UK, EU, Australia, Canada, and other Five Eyes and NATO nations.

CBOM data for classified systems is itself sensitive — potentially classified — because it reveals cryptographic architecture. FIPS 140-3 validation requirements constrain which PQC implementations can be deployed in federal systems. Note that SLH-DSA is not part of CNSA 2.0 — ML-DSA-87 is the designated general CNSA 2.0 signature algorithm, with LMS/XMSS permitted for specific applications such as firmware signing.

## 7. The First 90 Days

A concrete 90-day quick start:

Week 1-2: Develop a board-ready briefing framed around the four urgency drivers. Identify your executive sponsor. Secure agreement to fund a scoping assessment.

Week 3-4: Conduct the initial scoping assessment: identify your top 20 critical systems, estimate the size of your cryptographic estate (TLS endpoints, certificates, VPN tunnels, HSM-protected keys, code-signing pipelines), and identify your top 10 vendor dependencies.

Week 5-8: Build the full business case and budget request. Draft the program charter. Design the governance structure (SteerCo composition, QRPM role, workstream model). Begin assembling the cross-functional team. Enroll a 10-20 person training cohort in PQC fundamentals.

Week 9-10: Present the business case and secure multi-year budget commitment. Appoint the QRPM. Convene the first SteerCo meeting. Publish the charter and RACI. Designate "crypto champions" per platform team.

Week 11-12: Deploy automated discovery tools on Priority A systems (internet-facing, Tier-1). Begin CBOM structure design. Send PQC roadmap questionnaires to your top 10 strategic vendors. Start cryptographic policy revision.

Week 13 (Day 90): Deliver the first SteerCo progress report with initial discovery findings. Present KPI baselines and Q+1 targets. Confirm two hybrid pilot targets (TLS + VPN). Publish the Year 1 quarterly plan and board reporting template.

By end of Day 90 you should have: governance fully operational; training underway; Crypto-BOM v1 with ≥70% Tier-1 coverage in progress; two hybrid pilots selected; vendor questionnaires sent; policy updated; KPI baselines set.

## 8. Conclusion

PQC migration is the largest cryptographic overhaul most organizations will ever undertake. It is not a project with a completion date — it is a permanent operational capability that your organization needs to build and sustain. The standards are finalized. The regulatory deadlines are set. The threats — HNDL and TNFL — are already active.

We now have standardized algorithms (ML-KEM, ML-DSA, SLH-DSA), proven hybrid deployment patterns, a structured methodology tested in real-world programs at scale, and a regulatory environment that provides both urgency and air cover for the budget requests needed. The organizations that will navigate this transition successfully are those that start now, frame it as a multi-year program, secure governance and funding that will outlast any single budget cycle, and treat crypto-agility — not just PQC deployment — as the destination.

Start while it's a project, before it's a crisis.

---

Author bio: Marin Ivezic is the Founder of Applied Quantum (AppliedQuantum.com), a research-driven consulting firm. A former quantum entrepreneur, he has previously served as a Fortune Global 500 CISO, CTO, Big 4 partner, and leader at Accenture and IBM.
