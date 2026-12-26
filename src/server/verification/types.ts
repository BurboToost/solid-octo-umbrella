export interface VerificationRecord {
  id: string;
  origin: string;
  sessionHash: string;
  status: 'pending' | 'verified';
  createdAt: Date;
  expiresAt: Date;
  verifiedAt: Date | null;
  checkInFlightUntil: Date | null;
}

export interface VerificationRepository {
  deleteExpired(now: Date): Promise<void>;
  deletePending(sessionHash: string, origin: string): Promise<void>;
  findActivePending(
    sessionHash: string,
    origin: string,
    now: Date,
  ): Promise<VerificationRecord | null>;
  findActiveVerified(
    sessionHash: string,
    origin: string,
    now: Date,
  ): Promise<VerificationRecord | null>;
  findById(id: string): Promise<VerificationRecord | null>;
  insert(record: VerificationRecord): Promise<void>;
  tryClaimCheck(id: string, now: Date, leaseUntil: Date): Promise<VerificationRecord | null>;
  releaseCheck(id: string, leaseUntil: Date): Promise<void>;
  markVerified(id: string, verifiedAt: Date, expiresAt: Date): Promise<VerificationRecord | null>;
}
