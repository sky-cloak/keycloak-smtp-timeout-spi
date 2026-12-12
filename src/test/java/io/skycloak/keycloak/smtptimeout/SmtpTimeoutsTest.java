package io.skycloak.keycloak.smtptimeout;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

class SmtpTimeoutsTest {

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  ", "abc", "1.5", "0", "-1", "5001", "10000", "600000", "99999999999999999999"})
    void missingInvalidOrLongerValuesUseTheCap(String realmValue) {
        assertEquals(5000, SmtpTimeouts.effective(realmValue));
    }

    @ParameterizedTest
    @CsvSource({"1,1", "1500,1500", "4999,4999", "5000,5000", " 2000 ,2000"})
    void shorterRealmValuesAreKept(String realmValue, int expected) {
        assertEquals(expected, SmtpTimeouts.effective(realmValue));
    }

    @Test
    void eachTimeoutReadsItsOwnKey() {
        Map<String, String> smtp = Map.of("connectionTimeout", "1000", "timeout", "2000", "writeTimeout", "9000");
        assertEquals(1000, SmtpTimeouts.connectMillis(smtp));
        assertEquals(2000, SmtpTimeouts.readMillis(smtp));
        assertEquals(5000, SmtpTimeouts.writeMillis(smtp));
    }
}
