package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;

class SecretCipherTest {

    final SecretCipher cipher = new SecretCipher(new byte[32]);

    @Test
    void roundTripsAndUsesFreshIv() {
        String a = cipher.encrypt("p@ss wörd");
        String b = cipher.encrypt("p@ss wörd");
        assertThat(a).startsWith("v1:").isNotEqualTo(b).doesNotContain("p@ss");
        assertThat(cipher.decrypt(a)).isEqualTo("p@ss wörd");
    }

    @Test
    void rejectsWrongKeyAndTampering() {
        String enc = cipher.encrypt("secret");
        byte[] otherKey = new byte[32];
        otherKey[0] = 1;
        assertThatThrownBy(() -> new SecretCipher(otherKey).decrypt(enc)).isInstanceOf(IllegalStateException.class)
                .hasMessageNotContaining("secret");

        byte[] raw = Base64.getDecoder().decode(enc.substring(3));
        raw[raw.length - 1] ^= 1;
        assertThatThrownBy(() -> cipher.decrypt("v1:" + Base64.getEncoder().encodeToString(raw)))
                .isInstanceOf(IllegalStateException.class);
    }
}
