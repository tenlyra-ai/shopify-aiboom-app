/** @jsxImportSource preact */
import { render } from 'preact';
import { useEffect, useState } from 'preact/hooks';

const PRESET_OPTIONS = [
  { label: 'Vivix W1.2 · 5s 720p + Photo (Web Club ref $0.10)', value: 'vivix_720p_5s' },
  { label: 'Vivix W1.2 · 5s 1080p + Photo (Web Club ref $0.16)', value: 'vivix_1080p_5s' },
  { label: 'Kling 4.5 Preview · 3s 480p (Web Club ref $0.18)', value: 'kling45_480p_3s' },
  { label: 'Kling 4.5 Preview · 5s 480p (Web Club ref $0.29)', value: 'kling45_480p_5s' },
  { label: 'HappyWan · 5s 720p (Web Club ref $0.60)', value: 'happywan_720p_5s' },
];

const STYLE_OPTIONS = [
  { label: 'Studio 360 Orbit (Clean Commercial)', value: 'studio_orbit' },
  { label: 'Macro Lighting Reveal (Luxury)', value: 'macro_reveal' },
  { label: 'Lifestyle Tabletop Motion (TikTok / Reels)', value: 'lifestyle_table' },
  { label: 'Dynamic Ad Hook (Fast Zoom)', value: 'ad_hook' },
];

const ASPECT_OPTIONS = [
  { label: '9:16 Vertical (TikTok / Reels / Shorts)', value: '9:16' },
  { label: '1:1 Square (Meta Feed / Carousel)', value: '1:1' },
  { label: '16:9 Widescreen (Storefront Banner)', value: '16:9' },
];

const PRODUCT_QUERY = `#graphql
  query GetProductForAiboom($id: ID!) {
    product(id: $id) {
      id
      title
      featuredMedia {
        ... on MediaImage {
          image {
            url
          }
        }
      }
    }
  }
`;

export default async () => {
  render(<ProductVideoAction />, document.body);
};

function ProductVideoAction() {
  const shopifyApi = globalThis.shopify;
  const productId = shopifyApi?.data?.selected?.[0]?.id || '';

  const [product, setProduct] = useState(null);
  const [preset, setPreset] = useState('vivix_720p_5s');
  const [style, setStyle] = useState('studio_orbit');
  const [aspect, setAspect] = useState('9:16');
  const [customNote, setCustomNote] = useState('');
  const [quote, setQuote] = useState(null);
  const [busy, setBusy] = useState(false);
  const [statusText, setStatusText] = useState('');
  const [errorText, setErrorText] = useState('');
  const [attachError, setAttachError] = useState('');
  const [result, setResult] = useState(null);

  useEffect(() => {
    let active = true;
    if (!productId) return undefined;
    (async () => {
      try {
        const response = await fetch('shopify:admin/api/graphql.json', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: PRODUCT_QUERY, variables: { id: productId } }),
        });
        const json = await response.json();
        if (active) setProduct(json?.data?.product || null);
      } catch {
        if (active) setErrorText('Could not load product photo from Shopify Admin.');
      }
    })();
    return () => {
      active = false;
    };
  }, [productId]);

  const productImageUrl = product?.featuredMedia?.image?.url || '';
  const currentQuoteKey = `${productId}|${preset}|${aspect}`;
  const hasValidQuote = Boolean(
    quote &&
      quote.quoteToken &&
      quote.quoteKey === currentQuoteKey &&
      typeof quote.expiresAt === 'number' &&
      Date.now() < quote.expiresAt,
  );

  function invalidateQuote() {
    setQuote(null);
  }

  async function requestQuote() {
    if (!productId || !productImageUrl) {
      setErrorText('Add a featured product image before requesting a quote.');
      return;
    }
    setBusy(true);
    setErrorText('');
    setStatusText('Checking exact MCP credit quote on aiboom.ai/mcp...');
    try {
      const res = await fetch('/api/aiboom/quote', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ productGid: productId, preset, aspect }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body?.error || 'Quote failed.');
      const ttlMs = Math.min(10 * 60_000, Number(body.expiresInSec || 600) * 1000);
      setQuote({ ...body, quoteKey: currentQuoteKey, expiresAt: Date.now() + ttlMs });
      setStatusText(`Confirmed MCP quote: ${body.credits} credits (valid 10 min). Click "2. Confirm & Generate" to spend ${body.credits} credits.`);
    } catch (err) {
      setQuote(null);
      setErrorText(err?.message || 'Could not retrieve quote.');
    } finally {
      setBusy(false);
    }
  }

  async function runAnimate() {
    // Re-check expiration at exact click time (never rely solely on render-time hasValidQuote closure)
    const freshValid = Boolean(
      quote &&
        quote.quoteToken &&
        quote.quoteKey === currentQuoteKey &&
        typeof quote.expiresAt === 'number' &&
        Date.now() < quote.expiresAt,
    );
    if (!freshValid) {
      setQuote(null);
      setErrorText('Quote missing or expired. Click "1. Preview Exact Quote" first to confirm credit cost.');
      return;
    }
    setBusy(true);
    setErrorText('');
    setAttachError('');
    setResult(null);
    const confirmedQuoteToken = quote.quoteToken;
    setQuote(null);
    setStatusText('Generating product video ad via confirmed aiboom MCP quote (usually 30-90s)...');
    try {
      const res = await fetch('/api/aiboom/animate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          productGid: productId,
          quoteToken: confirmedQuoteToken,
          preset,
          style,
          aspect,
          customNote,
          attachToProduct: true,
        }),
      });
      const body = await res.json();
      if (!res.ok || body?.error || !body?.videoUrl || !body?.jobId) {
        throw new Error(body?.error || 'Video generation returned an incomplete response.');
      }
      setResult(body);
      if (body.attachError) {
        setAttachError(body.attachError);
        setStatusText(`Video ad rendered (${body.creditsSpent} MCP credits · job ${body.jobId}), but attaching to Shopify failed. Retry attach below without regenerating.`);
      } else {
        setStatusText(`Video ad ready (${body.creditsSpent} MCP credits) and submitted to Shopify product gallery (status: ${body.mediaStatus || 'UPLOADED'}).`);
      }
    } catch (err) {
      setErrorText(err?.message || 'Generation failed.');
    } finally {
      setBusy(false);
    }
  }

  async function retryAttachOnly() {
    if (!result?.videoUrl || !productId) return;
    setBusy(true);
    setAttachError('');
    setErrorText('');
    setStatusText('Retrying Shopify product gallery attachment (zero additional credits)...');
    try {
      const res = await fetch('/api/aiboom/attach', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          productGid: productId,
          videoUrl: result.videoUrl,
          altText: `${product?.title || 'Product'} — AI Product Video Ad`,
        }),
      });
      const body = await res.json();
      if (!res.ok || body.attachError) {
        setAttachError(body?.attachError || body?.error || 'Attach retry failed.');
      } else {
        setResult({ ...result, attachedToProduct: true, mediaStatus: body.mediaStatus });
        setStatusText(`Attached to Shopify product gallery (status: ${body.mediaStatus || 'UPLOADED'}).`);
      }
    } catch (err) {
      setAttachError(err?.message || 'Attach retry failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <s-admin-action heading="Animate Product Photo into Video Ad">
      <s-box padding="base">
        <s-stack direction="block" gap="base">
          <s-text>
            Turn <strong>{product?.title || 'this product'}</strong> into a social video ad using curated presets from{' '}
            <s-link href="https://aiboom.ai/?utm_source=shopify&utm_medium=admin_action" target="_blank">aiboom</s-link>.
            MCP calls bill in confirmed aiboom credits.
          </s-text>

          {!productImageUrl ? (
            <s-banner tone="warning" heading="Featured image required">
              Upload a featured product photo first so aiboom can animate your exact product.
            </s-banner>
          ) : null}

          {errorText ? <s-banner tone="critical" heading="Action failed">{errorText}</s-banner> : null}
          {attachError ? (
            <s-banner tone="warning" heading="Video rendered — Shopify attach needs retry">
              {attachError}
            </s-banner>
          ) : null}
          {statusText ? <s-banner tone="info">{statusText}</s-banner> : null}

          <s-select
            label="AI Video Preset (3 models · 5 presets)"
            value={preset}
            onChange={(e) => {
              setPreset(e.currentTarget.value);
              invalidateQuote();
            }}
          >
            {PRESET_OPTIONS.map((opt) => (
              <s-option key={opt.value} value={opt.value}>{opt.label}</s-option>
            ))}
          </s-select>

          <s-select
            label="Commercial Motion Style"
            value={style}
            onChange={(e) => setStyle(e.currentTarget.value)}
          >
            {STYLE_OPTIONS.map((opt) => (
              <s-option key={opt.value} value={opt.value}>{opt.label}</s-option>
            ))}
          </s-select>

          <s-select
            label="Aspect Ratio"
            value={aspect}
            onChange={(e) => {
              setAspect(e.currentTarget.value);
              invalidateQuote();
            }}
          >
            {ASPECT_OPTIONS.map((opt) => (
              <s-option key={opt.value} value={opt.value}>{opt.label}</s-option>
            ))}
          </s-select>

          <s-text-field
            label="Optional creative direction"
            value={customNote}
            onInput={(e) => setCustomNote(e.currentTarget.value)}
            placeholder="e.g. soft morning sunlight on marble counter, slow camera push-in"
          />

          <s-stack direction="inline" gap="base">
            <s-button onClick={requestQuote} disabled={busy || !productImageUrl}>
              1. Preview Exact Quote
            </s-button>
            {hasValidQuote ? <s-text><strong>{quote.credits} MCP credits</strong></s-text> : null}
          </s-stack>

          {result?.videoUrl ? (
            <s-banner tone="success" heading="Product Video Ready">
              <s-stack direction="block" gap="small">
                <s-link href={result.videoUrl} target="_blank">Download / Preview Generated MP4</s-link>
                {!result.attachedToProduct ? (
                  <s-button onClick={retryAttachOnly} disabled={busy}>
                    Retry Attach to Product (0 credits)
                  </s-button>
                ) : null}
              </s-stack>
            </s-banner>
          ) : null}
        </s-stack>
      </s-box>

      <s-button slot="primary-action" onClick={runAnimate} disabled={busy || !hasValidQuote}>
        {hasValidQuote ? `2. Confirm & Generate (${quote.credits} cr)` : '2. Confirm & Generate'}
      </s-button>
      <s-button slot="secondary-actions" onClick={() => shopifyApi?.close?.()}>
        Close
      </s-button>
    </s-admin-action>
  );
}
