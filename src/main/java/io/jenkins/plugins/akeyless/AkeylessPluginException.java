package io.jenkins.plugins.akeyless;

import hudson.AbortException;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * @author alexeydolgopyatov
 */
public class AkeylessPluginException extends RuntimeException {
    private static final Logger LOGGER = Logger.getLogger(AkeylessPluginException.class.getName());

    public AkeylessPluginException(String s) {
        super(s);
    }

    public AkeylessPluginException(String s, Throwable throwable) {
        super(s, throwable);
    }

    /**
     * Converts this exception into an {@link AbortException}. Jenkins prints only the message of an
     * {@code AbortException} in the build log (no stack trace), which is what we want for expected,
     * user-fixable failures such as a wrong path or key name. The original exception is kept in the
     * Jenkins system log at {@code FINE} for troubleshooting.
     */
    public AbortException toAbortException() {
        LOGGER.log(Level.FINE, "Akeyless plugin failure: " + getMessage(), this);
        return new AbortException(getMessage());
    }
}
