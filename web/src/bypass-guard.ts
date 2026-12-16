interface ConfirmationScope {
  requires_confirm_global?: boolean;
  requires_confirm_wildcard?: boolean;
  requires_confirm_bypass_risk?: boolean;
}

// Re-evaluate the preview's requirements on every change and again at submit.
export function reviewConfirmed(scope: ConfirmationScope, global: boolean, wildcard: boolean, risk: boolean): boolean {
  return (!scope.requires_confirm_global || global)
    && (!scope.requires_confirm_wildcard || wildcard)
    && (!scope.requires_confirm_bypass_risk || risk);
}

export function canOfferDirect(status?: string): boolean {
  return status?.toLowerCase() !== 'degraded_direct';
}
