// The saved status reflects the limits at probe time. The server may also
// flag an older open result after the operator enables stricter checks.
export function directQualityView(status: string, qualityStatus?: string) {
  const current = (qualityStatus || status).toLowerCase();
  return {
    status: current,
    hideDirect: current === 'degraded_direct' || !!qualityStatus,
  };
}
