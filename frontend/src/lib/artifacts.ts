/**
 * Evidence-artifact URL helpers.
 *
 * Artifacts (screenshots, redacted extraction dumps) are stored per-campaign and
 * served by the API at `/api/v1/artifacts/{campaign}/{file}`. Because an <img>/<a>
 * tag cannot set an Authorization header, the read route also accepts the
 * dashboard token as a `?token=` query param — this helper appends it. It also
 * rewrites the leading `/api/v1` to the configured API base (dev override).
 */

import { getApiBase } from "@/store/settings";
import { getAuthToken } from "@/store/auth";

const IMG_EXT = /\.(png|jpe?g|webp|gif)(\?|$)/i;

/** True when the reference points at a renderable image. */
export function isImageArtifact(src: string | undefined): boolean {
  return !!src && IMG_EXT.test(src);
}

const TEXT_CT = /^(text\/|application\/json)/i;

/** True when the artifact's content-type is safe to view inline as text. */
export function isTextArtifact(contentType: string | undefined): boolean {
  return !!contentType && TEXT_CT.test(contentType);
}

function withToken(u: string): string {
  const t = getAuthToken();
  if (!t) return u;
  return `${u}${u.includes("?") ? "&" : "?"}token=${encodeURIComponent(t)}`;
}

/**
 * Resolve a stored artifact reference to a loadable URL:
 *  - absolute http(s) URLs are returned as-is (with token if same-API),
 *  - `/api/v1/...` paths get the configured API base + auth token,
 *  - anything else (legacy container paths) is returned untouched.
 */
export function artifactUrl(src: string | undefined): string {
  if (!src) return "";
  if (/^https?:\/\//i.test(src)) return src;
  if (src.startsWith("/api/v1/")) {
    const base = getApiBase().replace(/\/$/, ""); // "/api/v1" (default) or full URL
    return withToken(base + src.slice("/api/v1".length));
  }
  return src;
}

/** Same as {@link artifactUrl} but asks the API to serve the bytes INLINE
 *  (Content-Disposition: inline) so a text artifact opens as viewable content
 *  instead of a download. */
export function artifactViewUrl(src: string | undefined): string {
  const u = artifactUrl(src);
  if (!u) return "";
  return `${u}${u.includes("?") ? "&" : "?"}disposition=inline`;
}
