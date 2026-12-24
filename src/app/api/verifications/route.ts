import { getVerificationHandlerDeps } from '@/server/container';
import { handleCreateVerification } from '@/server/verification/handler';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<Response> {
  return handleCreateVerification(request, getVerificationHandlerDeps());
}
