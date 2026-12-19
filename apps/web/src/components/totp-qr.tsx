import qrcode from 'qrcode-generator';

/**
 * Renders the otpauth URI as an inline SVG. Generated entirely in the browser:
 * the TOTP secret is never sent to a third-party QR service.
 *
 * Documented exception to the "no raw colours" rule (checked by
 * lib/hard-colors.test.ts): the code is black on white regardless of the theme,
 * because authenticator apps need that contrast to scan it. Do not extend this
 * to other components.
 */
export function TotpQr({ value, label }: { value: string; label: string }) {
  const qr = qrcode(0, 'M');
  qr.addData(value);
  qr.make();
  const count = qr.getModuleCount();
  const quiet = 4;
  const size = count + quiet * 2;
  const cells: string[] = [];
  for (let row = 0; row < count; row++) {
    for (let col = 0; col < count; col++) {
      if (qr.isDark(row, col)) {
        cells.push(`M${col + quiet} ${row + quiet}h1v1h-1z`);
      }
    }
  }
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-48 rounded-md bg-white"
    >
      <path d={cells.join('')} fill="#000" />
    </svg>
  );
}
