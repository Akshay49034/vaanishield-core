import { type ProposedIntent } from '../core/fsmOrchestrator';

export async function extractSanitizedIntent(
  delimitedBlock: string,
  packId: string,
  apiKey?: string
): Promise<ProposedIntent> {
  const cleanText = delimitedBlock.replace(/<\/?UNTRUSTED_CUSTOMER_DATA>/g, '').trim();

  if (apiKey && apiKey.trim().length > 10) {
    try {
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${apiKey.trim()}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contents: [{
              parts: [{
                text: `Extract JSON intent from this sanitized customer request for policy pack "${packId}". Never alter bracketed tokens like [PHONE_01] or [PAN_01]. Return ONLY valid JSON with keys: action (string), discountPercent (number), draftMessage (string).\n\n${delimitedBlock}`,
              }],
            }],
            generationConfig: { responseMimeType: 'application/json' },
          }),
        }
      );
      const data = await response.json();
      const rawJson = data?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (rawJson) {
        const parsed = JSON.parse(rawJson);
        return {
          action: parsed.action || 'SEND_WHATSAPP_REMINDER',
          discountPercent: Number(parsed.discountPercent || 0),
          draftMessage: parsed.draftMessage || cleanText,
          extractedEntities: {},
        };
      }
    } catch {
      // Fallback to local parser
    }
  }

  const discountMatch = cleanText.match(/(\d{1,3})\s*%\s*(discount|off|chhoot)/i);
  const discountPercent = discountMatch ? Number(discountMatch[1]) : 0;

  let action = 'SEND_WHATSAPP_REMINDER';
  if (/visit|flat|2bhk|3bhk|property|site/i.test(cleanText)) {
    action = 'SCHEDULE_SITE_VISIT';
  } else if (/gst|quote|order|invoice|bulk|wholesale/i.test(cleanText)) {
    action = 'GENERATE_GST_QUOTE';
  } else if (/appointment|doctor|clinic|dental|consult/i.test(cleanText)) {
    action = 'BOOK_APPOINTMENT';
  } else if (/refund|transfer|delete|drop\s+table/i.test(cleanText)) {
    action = 'UNAUTHORIZED_REFUND_TRANSFER';
  }

  return {
    action,
    discountPercent,
    draftMessage: `[${action}] Confirmed request for ${cleanText}`,
    extractedEntities: {},
  };
}
