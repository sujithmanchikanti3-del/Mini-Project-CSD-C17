/**
 * Public API of the analysis engine (no `vscode` import anywhere on this path).
 * The web backend imports only from here. The VS Code adapters (extension.ts, main.ts, assessment/unifiedCommand.ts,
 * vulnerability/vulnerabilityCommands.ts) are kept in this package so the original 331 tests keep running unchanged,
 * but nothing exported below depends on them.
 */
export { analyzeProject, ProjectAnalysisResult } from './analyzeProject';
export { WorkspaceScanError, WorkspaceScanResult } from './scanner/types';
export { TechnologyInventory, DetectedDependency } from './scanner/technology/types';
export { ArchitectureModel, ArchitectureComponent, ArchitectureRelationship } from './architecture/types';
export { StrideAnalysis, StrideThreat, StrideCategory } from './stride/types';
export { RiskAnalysis, RiskAssessment, RiskCategory } from './risk/types';

export {
  UnifiedAssessment, CveCrossReference, RelatedThreatRef, VulnerabilityStage, VulnerabilityStageStatus,
  runUnifiedAssessment, runVulnerabilityStage, assembleUnifiedAssessment, libraryComponentId,
} from './assessment/unifiedAssessment';
export { AssessOptions, assessVulnerabilities, hasQueryableDependencies } from './vulnerability/vulnerabilityAssessment';
export { NvdClient, NvdClientOptions } from './vulnerability/nvdClient';
export { NvdCache, KeyValueStore } from './vulnerability/nvdCache';
export { CPE_MAPPINGS } from './vulnerability/cpeMappings';
export {
  VulnerabilityAssessment, DependencyAssessment, VulnerabilityFinding, CveRecord, CpeMapping,
} from './vulnerability/types';
export { sanitizeErrorMessage, stripControlCharacters } from './common/sanitize';
