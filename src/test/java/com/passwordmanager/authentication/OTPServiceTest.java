package com.passwordmanager.authentication;

import com.passwordmanager.TestSupport;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.time.Duration;
import static org.junit.jupiter.api.Assertions.*;

class OTPServiceTest {
    private TestSupport s;
    private long userId;

    @BeforeEach void setUp(@TempDir Path dir) throws Exception {
        s = new TestSupport(dir);
        userId = s.signUpAlice();
    }
    @AfterEach void tearDown() { s.close(); }

    private void enableOtp() { s.auth.saveSettings(userId, true, 12, 5, 5); }

    @Test void otpSuccessViaLoginFlowActivatesKey() throws Exception {
        enableOtp();
        var r = s.auth.login("alice", "Master1!".toCharArray());
        assertEquals(AuthenticationService.Status.OTP_REQUIRED, r.status());
        assertFalse(s.vaultKeys.hasActiveKey(), "vault must stay locked until OTP succeeds");
        assertTrue(s.vaultKeys.hasPendingKey());
        String code = s.otpProvider.lastCode();
        assertNotNull(code);
        assertEquals("alice@example.com", s.otpProvider.lastDestination.get());
        assertEquals(OTPService.VerifyResult.SUCCESS, s.auth.verifyOtp(userId, code));
        assertTrue(s.vaultKeys.hasActiveKey());
    }

    @Test void wrongOtpCountsAttemptsAndThirdInvalidates() throws Exception {
        enableOtp();
        s.auth.login("alice", "Master1!".toCharArray());
        String code = s.otpProvider.lastCode();
        String wrong = code.equals("000000") ? "000001" : "000000";
        assertEquals(OTPService.VerifyResult.WRONG_CODE, s.auth.verifyOtp(userId, wrong));
        assertEquals(OTPService.VerifyResult.WRONG_CODE, s.auth.verifyOtp(userId, wrong));
        assertEquals(OTPService.VerifyResult.ATTEMPTS_EXCEEDED, s.auth.verifyOtp(userId, wrong));
        // Even the correct code no longer works.
        assertEquals(OTPService.VerifyResult.NO_ACTIVE_OTP, s.auth.verifyOtp(userId, code));
        assertFalse(s.vaultKeys.hasActiveKey());
    }

    @Test void expiredOtpRejected() throws Exception {
        s.otpService.issueOtp(userId, "alice@example.com");
        String code = s.otpProvider.lastCode();
        s.clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertEquals(OTPService.VerifyResult.EXPIRED, s.otpService.verify(userId, code));
    }

    @Test void otpIsSingleUse() throws Exception {
        s.otpService.issueOtp(userId, "alice@example.com");
        String code = s.otpProvider.lastCode();
        assertEquals(OTPService.VerifyResult.SUCCESS, s.otpService.verify(userId, code));
        assertEquals(OTPService.VerifyResult.NO_ACTIVE_OTP, s.otpService.verify(userId, code));
    }

    @Test void noActiveOtpVerify() {
        assertEquals(OTPService.VerifyResult.NO_ACTIVE_OTP, s.otpService.verify(userId, "123456"));
    }

    @Test void resendIssuesNewCode() throws Exception {
        enableOtp();
        s.auth.login("alice", "Master1!".toCharArray());
        s.auth.resendOtp(userId);
        String code = s.otpProvider.lastCode();
        assertEquals(OTPService.VerifyResult.SUCCESS, s.auth.verifyOtp(userId, code));
    }
}
