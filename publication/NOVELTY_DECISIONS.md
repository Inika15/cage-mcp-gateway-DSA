# Novelty decisions and falsifiable candidates

Status: targeted source check, not an exhaustive novelty certification. The current turn verified primary abstracts and repository descriptions; it did not reread every full paper. Prior detailed claims in the bibliography need page-level verification before submission.

## Closest overlap

- CARE (https://arxiv.org/abs/2607.21642): static-first command canonicalization and evidence over structure, semantics, paths and provenance. A normalization-plus-rules pipeline is not a new contribution by itself.
- AuthorizationBench (https://arxiv.org/abs/2610.27548): explicit authorization evaluation with executable tasks and observable authorized/out-of-scope paths. Permission-aware evaluation alone is not novel.
- guardscope (https://arxiv.org/abs/2611.15223): reconciles guard records with kernel ground truth to measure coverage of action paths. An OS observer alone is not novel.
- Smoosh (https://arxiv.org/abs/1907.05308): executable shell semantics and comparisons across shell implementations. Shell differential testing alone is not novel.

## Borrowed methods

Metamorphic testing motivates checking known relations between observations when full expected behaviour is difficult to specify. Contrast sets motivate varying a single decision-relevant property. Selective classification motivates reporting error together with decision coverage rather than hiding abstentions. These are established methods; attribute them instead of calling them inventions.

## Candidate study contribution

Cross two independent axes: (A) shell syntax variants with observed equivalent effects, and (B) changed authorization with the same observed effects. Report syntax consistency and authorization sensitivity separately, together with unresolved-observation and review rates. This can distinguish a guard confused by syntax from one that lacks permission inputs. A four-cell design and a robust empirical finding across independent sources may be useful; neither priority nor publication strength is currently established.

Failure condition: if results merely show that command-only guards cannot react to unseen permissions, the experiment establishes an obvious interface limitation and is insufficient as the main contribution. If guard rankings depend only on unequal context or warning treatment, correct the comparison rather than claim superiority. Replicate any remaining distinction on independent task groups.

## Implementation consequence

Keep syntax and permission axes explicit in the controlled-task package. Observation failures remain unresolved. Preserve native baseline configurations and identify any policy-aware extension as a separate system. Add decision-coverage reporting to the existing pair scorer before comparing systems. This change improves interpretability; it is not itself claimed as novel.
