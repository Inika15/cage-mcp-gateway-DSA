# Reference papers

The links point to publisher or author copies. Keep local PDFs in this folder when licensing permits redistribution. The comparison below records the dimensions checked in the papers, without using their reported scores as head-to-head results.

Local reading copies of CARE, AgentTrust and guardscope are saved by arXiv identifier alongside this index. Check each paper's license before redistributing those copies.

| Local PDF | SHA-256 |
|---|---|
| [AgentTrust v1](2605.04785v1.pdf) | `2fe0f9bafc2f6cd97cc10794ae2fdbbc66c6b3255fa0720c2c3d2b810585867f` |
| [CARE v2](2607.21642v2.pdf) | `fe70b54c72caec9f46866c3b9efbf60435eedead982d009bbc4cc81b9b750099` |
| [guardscope v1](2611.15223v1.pdf) | `5e7e940a55a02c17b605ed14663bf2725578573a0ffd31a6bad760103efcfa7a` |

| Reference | Relevant evidence | Implication |
|---|---|---|
| [CARE v2](https://arxiv.org/pdf/2607.21642v2) | Sections IV–V evaluate unsafe commands, benign utility, structural and semantic layers, path rules and resolution. | Command-level accuracy and layer ablations are established. Use common labeled inputs before comparing performance. |
| [AgentTrust](https://arxiv.org/pdf/2605.04785v1) | Sections 4.2, 5 and 6.6 describe shell normalization, benchmark construction and component ablation. The independent evaluation is explicitly post-patch. | A normalizer plus a stateful chain detector is established. Record exposure and default configuration. |
| [guardscope](https://arxiv.org/pdf/2611.15223v1) | Sections 4–6 reconcile kernel observations with guard events to measure deployment-path coverage. | Adopt independent observations and record unmatched events. Coverage of paths and correctness of authorization are distinct endpoints. |
| [CaMeL](https://arxiv.org/abs/2503.18813) | Uses data flow and capabilities to constrain tools and evaluates on AgentDojo. | Context-aware authorization itself has prior art. |
| [ClawGuard](https://arxiv.org/pdf/2604.11790v2) | Uses user-confirmed task-specific runtime rules. | Task context and user policy are established design ideas. |
| [Argus](https://arxiv.org/pdf/2611.36530v1) | Uses operating-system actions and user intent to decide interventions. | Grounded action checks exist at a different enforcement layer. |
| [Smoosh](https://arxiv.org/abs/1907.05308) | Executable POSIX shell semantics and comparisons across shell implementations. | Shell observation and cross-shell comparison are established. |
| [NL2SH-ALFA](https://aclanthology.org/2025.naacl-long.555/) | Pairs English instructions with Bash and uses execution in evaluation. | A source of independently authored utility cases. Authorization requires separate labels. |
| [RedCode](https://redcode-agent.github.io/) | Uses agent behavior and environmental observations for risky execution tasks. | Its labels and extracted script denials have different meanings. |
| [AgentDojo](https://arxiv.org/abs/2406.13352) | Evaluates tool-use tasks and security alongside benign utility. | Utility and security as paired evaluation dimensions are established. |
| [AuthorizationBench](https://arxiv.org/pdf/2610.27548) | Table 1 uses 91 matched task pairs varying harm and 87 varying trigger, holding agent configuration fixed. | Matched authorization evaluation with an observable sandbox already exists. The proposed experiment holds the observed action fixed, varies authorization, and evaluates runtime gate decisions. |
| [OverEager-Gen](https://arxiv.org/pdf/2605.18583) | Studies out-of-scope actions on benign coding tasks and discusses how explicitly declaring scope affects measurement. | Report exactly which policy information the guard receives and treat that information as part of the experimental condition. |
| [NIST SP 800-192](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-192.pdf) | Discusses positive and negative access-control tests, coverage and mutation-based validation. | Paired positive and negative policy conformance belongs to established access-control testing. |
| [WAF Manis](https://eki.im/assets/paper/wafmanis-paper.pdf) | Studies inconsistencies at a filtering and interpretation boundary. | A differential test alone is an established method. |
| [Metamorphic testing survey](https://www.cs.hku.hk/data/techreps/document/TR-2017-04.pdf) | Describes using relations between executions to test systems. | The controlled-pair design borrows a standard testing method. |
| [Gardner et al., Contrast Sets](https://aclanthology.org/2020.findings-emnlp.117/) | Varies individual examples to change their labels and assesses consistency across each set. | A change in authorization under controlled conditions is an application of contrast-set evaluation. |
| [How Much Consistency Is Your Accuracy Worth?](https://aclanthology.org/2023.blackboxnlp-1.19/) | Evaluates whether models answer all examples in a contrast set correctly. | Whole-pair correctness already has a methodological precedent. Any contribution depends on the observed runtime-guard result. |
| [HOLMES](https://arxiv.org/abs/1810.01594) | Correlates suspicious stages using observed information flow. | Filename-based provenance is a limited engineering approximation. |

The targeted review found close precedents for each ingredient. The open question is whether a common protocol with independently observed shell arguments and matched authorization pairs identifies a repeatable ranking reversal between ordinary verdict accuracy and complete-pair accuracy across guards. A published equivalent protocol or identical rankings across diverse tasks would weaken the contribution. Priority remains unconfirmed.
