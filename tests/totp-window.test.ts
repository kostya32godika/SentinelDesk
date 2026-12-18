import { Secret, TOTP } from "otpauth";
import { expect, test } from "vitest";
import { factorStep } from "../backend/src/security.js";

test("TOTP возвращает номер принятого шага в окне ±1, включая смену интервала", () => {
  const secret = new Secret({ buffer: Uint8Array.from({ length: 20 }, (_, i) => i).buffer });
  const otp = new TOTP({ secret, period: 30, digits: 6, algorithm: "SHA1" });
  const step = 60_000_000;
  const interval = 30_000;
  for (const offset of [-2, -1, 0, 1, 2]) {
    const code = otp.generate({ timestamp: (step + offset) * interval });
    const accepted = Math.abs(offset) <= 1 ? step + offset : null;
    for (const now of [step * interval, (step + 1) * interval - 1]) {
      expect(factorStep(secret.base32, code, now)).toBe(accepted);
    }
  }
});
