package kg.beeline.dockermcp;

/** Thrown both for missing containers and for containers hidden by the name pattern, so hidden ones are not revealed. */
public class ContainerNotFoundException extends RuntimeException {

    public ContainerNotFoundException(String ref) {
        super("No such container: " + ref);
    }
}
