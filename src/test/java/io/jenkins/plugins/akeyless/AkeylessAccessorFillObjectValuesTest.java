package io.jenkins.plugins.akeyless;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.gson.internal.LinkedTreeMap;
import hudson.EnvVars;
import io.jenkins.plugins.akeyless.model.AkeylessSecret;
import io.jenkins.plugins.akeyless.model.AkeylessSecretBase;
import io.jenkins.plugins.akeyless.model.AkeylessSecretValue;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.*;
import org.junit.jupiter.api.Test;

class AkeylessAccessorFillObjectValuesTest {

    private static PrintStream logger() {
        return new PrintStream(new ByteArrayOutputStream());
    }

    @Test
    void fillsValuesFromPlainStringSecret() {
        String path = "/s/plain";
        AkeylessSecretValue value = new AkeylessSecretValue("data");
        AkeylessSecret secret = new AkeylessSecret(path, Collections.singletonList(value));

        AkeylessAccessor fake = new AkeylessAccessor(null, null) {
            @Override
            public Map<String, Object> getSecret(String token, AkeylessSecretBase akeylessSecret) {
                Map<String, Object> values = new HashMap<>();
                values.put(path, "hello\nworld");
                return values;
            }
        };

        Map<String, String> env = new HashMap<>();
        AkeylessAccessor.fillObjectValues(logger(), new EnvVars(), fake, "tkn", Collections.singletonList(secret), env);

        assertThat(env.get("data"), is("hello\nworld"));
    }

    @Test
    void fillsValuesFromStructuredSecret() {
        String path = "/s/json";
        AkeylessSecretValue value = new AkeylessSecretValue("username");
        value.setEnvVar("DB_USER");
        AkeylessSecret secret = new AkeylessSecret(path, Collections.singletonList(value));

        AkeylessAccessor fake = new AkeylessAccessor(null, null) {
            @Override
            public Map<String, Object> getSecret(String token, AkeylessSecretBase akeylessSecret) {
                LinkedTreeMap<String, Object> inner = new LinkedTreeMap<>();
                inner.put("username", "admin");
                Map<String, Object> values = new HashMap<>();
                values.put(path, inner);
                return values;
            }
        };

        Map<String, String> env = new HashMap<>();
        AkeylessAccessor.fillObjectValues(logger(), new EnvVars(), fake, "tkn", Collections.singletonList(secret), env);

        assertThat(env.get("DB_USER"), is("admin"));
    }

    @Test
    void throwsWhenRequiredValueMissing() {
        String path = "/s/missing";
        AkeylessSecretValue value = new AkeylessSecretValue("password");
        // value is required by default
        AkeylessSecret secret = new AkeylessSecret(path, Collections.singletonList(value));

        AkeylessAccessor fake = new AkeylessAccessor(null, null) {
            @Override
            public Map<String, Object> getSecret(String token, AkeylessSecretBase akeylessSecret) {
                LinkedTreeMap<String, Object> inner = new LinkedTreeMap<>();
                inner.put("username", "admin");
                Map<String, Object> values = new HashMap<>();
                values.put(path, inner);
                return values;
            }
        };

        Map<String, String> env = new HashMap<>();
        AkeylessPluginException e = assertThrows(
                AkeylessPluginException.class,
                () -> AkeylessAccessor.fillObjectValues(
                        logger(), new EnvVars(), fake, "tkn", Collections.singletonList(secret), env));

        assertThat(e.getMessage().contains("Key 'password' was not found in secret /s/missing"), is(true));
        assertThat(e.getMessage().contains("available keys: ["), is(true));
        // only key names are listed, never values
        assertThat(e.getMessage().contains("admin"), is(false));
    }

    @Test
    void emptyKeyNameGivesClearMessageInsteadOfNull() {
        String path = "/s/dynamic";
        // Jenkins stores an empty "Key Name" field as null
        AkeylessSecretValue value = new AkeylessSecretValue("");
        AkeylessSecret secret = new AkeylessSecret(path, Collections.singletonList(value));

        AkeylessAccessor fake = new AkeylessAccessor(null, null) {
            @Override
            public Map<String, Object> getSecret(String token, AkeylessSecretBase akeylessSecret) {
                LinkedTreeMap<String, Object> inner = new LinkedTreeMap<>();
                inner.put("username", "admin");
                inner.put("password", "s3cr3t");
                Map<String, Object> values = new HashMap<>();
                values.put(path, inner);
                return values;
            }
        };

        AkeylessPluginException e = assertThrows(
                AkeylessPluginException.class,
                () -> AkeylessAccessor.fillObjectValues(
                        logger(), new EnvVars(), fake, "tkn", Collections.singletonList(secret), new HashMap<>()));

        assertThat(e.getMessage().startsWith("The Key Name for secret /s/dynamic is empty"), is(true));
        assertThat(e.getMessage().contains("null"), is(false));
        assertThat(e.getMessage().contains("password"), is(true));
        assertThat(e.getMessage().contains("s3cr3t"), is(false));
    }

    @Test
    void abortExceptionCarriesOnlyTheMessage() {
        AkeylessPluginException e = new AkeylessPluginException("not found", new RuntimeException("boom"));
        hudson.AbortException abort = e.toAbortException();

        assertThat(abort.getMessage(), is("not found"));
        // no cause chain, so nothing extra is printed by Jenkins
        assertThat(abort.getCause() == null, is(true));
    }
}
