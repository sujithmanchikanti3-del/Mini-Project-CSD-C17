import { UnifiedAssessment } from '../../engine';
import { AiAnalysis } from '../ai/types';

export type AssessmentStatus = 'queued' | 'running' | 'completed' | 'failed';
export type StageName = 'upload' | 'extraction' | 'analysis' | 'nvd' | 'ai';
export type StageState = 'pending' | 'running' | 'done' | 'skipped' | 'failed';

export interface StageInfo {
  name: StageName;
  state: StageState;
  detail?: string;
}

export interface AssessmentOptions {
  /** Explicit permission to send CPE product names (and the optional NVD key) to services.nvd.nist.gov. */
  useNvd: boolean;
  /** Explicit permission to send a structured summary of findings (no source code) to the AI provider. */
  useAi: boolean;
}

export interface AssessmentResult {
  unified: UnifiedAssessment;
  ai: AiAnalysis;
}

export interface AssessmentRecord {
  id: string;
  projectName: string;
  uploadedFilename: string;
  /** Input origin; omitted on older records and treated as ZIP. */
  sourceType?: 'zip' | 'url';
  /** Submitted application URL; never contains credentials. */
  sourceUrl?: string;
  createdAt: string;
  finishedAt?: string;
  status: AssessmentStatus;
  stages: StageInfo[];
  options: AssessmentOptions;
  extraction?: { fileCount: number; totalBytes: number; skipped: Array<{ name: string; reason: string }> };
  result?: AssessmentResult;
  error?: string;
}

export interface AssessmentSummary {
  id: string;
  projectName: string;
  createdAt: string;
  status: AssessmentStatus;
  options: AssessmentOptions;
  counts?: { threats: number; affected: number; possible: number; criticalCve: number; risk: Record<string, number> };
  nvdStatus?: string;
  aiStatus?: string;
}

/** Storage contract. Every operation is scoped to a SHA-256 anonymous-device hash. */
export interface AssessmentRepository {
  save(record: AssessmentRecord, deviceHash: string): Promise<void>;
  get(id: string, deviceHash: string): Promise<AssessmentRecord | null>;
  delete(id: string, deviceHash: string): Promise<boolean>;
  list(deviceHash: string): Promise<AssessmentRecord[]>;
  clear(deviceHash: string): Promise<number>;
  ready?: Promise<void>;
  close?: () => Promise<void>;
}
