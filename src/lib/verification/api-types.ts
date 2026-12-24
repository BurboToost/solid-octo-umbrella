import type { VerificationFailureReason } from './messages';

export interface CreateVerificationRequest {
  url: string;
  startOver?: boolean;
}

export interface PendingVerificationDto {
  id: string;
  status: 'pending';
  origin: string;
  filePath: string;
  fileContent: string;
  expiresAt: string;
}

export interface VerifiedVerificationDto {
  id: string;
  status: 'verified';
  origin: string;
  verifiedUntil: string;
}

export type VerificationDto = PendingVerificationDto | VerifiedVerificationDto;

export type CheckVerificationResponse =
  | { verified: true; id: string; origin: string; verifiedUntil: string }
  | { verified: false; reason: VerificationFailureReason; message: string };

export interface ApiErrorBody {
  error: string;
  message: string;
  retryAfterSeconds?: number;
}
