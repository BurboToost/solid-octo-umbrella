import { getVerificationHandlerDeps } from '@/server/container';
import { handleCheckVerification } from '@/server/verification/handler';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  const { id } = await context.params;
  return handleCheckVerification(request, id, getVerificationHandlerDeps());
}
