package kg.beeline.dockermcp;

/** SSH connection, authentication, host-key or remote command failure. Messages never contain passwords. */
public class RemoteCommandException extends RuntimeException {

    public RemoteCommandException(String message) {
        super(message);
    }

    public RemoteCommandException(String message, Throwable cause) {
        super(message, cause);
    }
}
