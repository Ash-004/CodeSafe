package io.praetor;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.openrewrite.ExecutionContext;
import org.openrewrite.InMemoryExecutionContext;
import org.openrewrite.SourceFile;
import org.openrewrite.java.JavaIsoVisitor;
import org.openrewrite.java.JavaParser;
import org.openrewrite.java.tree.J;
import org.openrewrite.java.tree.JavaType;
import org.openrewrite.java.tree.TypeUtils;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Praetor callgraph emitter.
 *
 * Usage: java -jar praetor-emit.jar <repo-root> <output-json>
 *
 * Walks every .java under repo-root, parses with OpenRewrite, emits a JSON
 * document with shape: {nodes: [...], edges: [...]}. Each node carries
 * fully-qualified-name, file, line, signature, annotations, kind. Each edge
 * carries from, to, line, kind (invoke / extends / implements).
 */
public class CgEmit {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: java -jar praetor-emit.jar <repo-root> <output-json>");
            System.exit(2);
        }
        Path repoRoot = Paths.get(args[0]).toAbsolutePath().normalize();
        Path outputJson = Paths.get(args[1]).toAbsolutePath().normalize();

        long t0 = System.currentTimeMillis();
        List<Path> javaFiles = findJavaFiles(repoRoot);
        System.err.println("[praetor-emit] found " + javaFiles.size() + " .java files under " + repoRoot);

        if (javaFiles.isEmpty()) {
            writeJson(outputJson, new Acc());
            System.err.println("[praetor-emit] no java sources, wrote empty graph in " + (System.currentTimeMillis() - t0) + "ms");
            return;
        }

        ExecutionContext ctx = new InMemoryExecutionContext(Throwable::printStackTrace);
        JavaParser parser = JavaParser.fromJavaVersion()
                .logCompilationWarningsAndErrors(false)
                .build();

        List<SourceFile> sources = parser
                .parse(javaFiles, repoRoot, ctx)
                .collect(Collectors.toList());

        Acc acc = new Acc();
        CgEmitVisitor visitor = new CgEmitVisitor(repoRoot, acc);
        for (SourceFile sf : sources) {
            try {
                visitor.visit(sf, ctx);
            } catch (Exception e) {
                System.err.println("[praetor-emit] visit failed for " + sf.getSourcePath() + ": " + e.getMessage());
            }
        }
        writeJson(outputJson, acc);
        System.err.println("[praetor-emit] wrote " + acc.nodes.size() + " nodes / "
                + acc.edges.size() + " edges in " + (System.currentTimeMillis() - t0) + "ms");
    }

    private static List<Path> findJavaFiles(Path root) throws IOException {
        if (!Files.isDirectory(root)) return List.of();
        List<Path> out = new ArrayList<>();
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                String name = dir.getFileName() == null ? "" : dir.getFileName().toString();
                if (name.equals("target") || name.equals("build") || name.equals("node_modules")
                        || name.startsWith(".") || name.equals("out")) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (file.toString().endsWith(".java")) out.add(file);
                return FileVisitResult.CONTINUE;
            }
        });
        return out;
    }

    private static void writeJson(Path path, Acc acc) throws IOException {
        Files.createDirectories(path.getParent() == null ? Paths.get(".") : path.getParent());
        ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        mapper.writeValue(path.toFile(), acc);
    }

    // ---- Accumulator + record types (Jackson-friendly) ----

    public static class Acc {
        public final List<Node> nodes = new ArrayList<>();
        public final List<Edge> edges = new ArrayList<>();
    }

    public static class Node {
        public String fqn;
        public String file;
        public int line;
        public String signature;
        public List<String> annotations = new ArrayList<>();
        public String kind; // "method" | "class" | "interface"

        public Node() {}
        public Node(String fqn, String file, int line, String signature, List<String> annotations, String kind) {
            this.fqn = fqn;
            this.file = file;
            this.line = line;
            this.signature = signature;
            this.annotations = annotations;
            this.kind = kind;
        }
    }

    public static class Edge {
        public String from;
        public String to;
        public int line;
        public String kind; // "invoke" | "extends" | "implements"

        public Edge() {}
        public Edge(String from, String to, int line, String kind) {
            this.from = from;
            this.to = to;
            this.line = line;
            this.kind = kind;
        }
    }

    // ---- Visitor ----

    static class CgEmitVisitor extends JavaIsoVisitor<ExecutionContext> {
        private final Path repoRoot;
        private final Acc acc;
        private String currentFile = "?";
        private final Deque<String> classStack = new ArrayDeque<>();
        private final Deque<String> methodStack = new ArrayDeque<>();

        CgEmitVisitor(Path repoRoot, Acc acc) {
            this.repoRoot = repoRoot;
            this.acc = acc;
        }

        @Override
        public J.CompilationUnit visitCompilationUnit(J.CompilationUnit cu, ExecutionContext ctx) {
            this.currentFile = relPath(cu.getSourcePath());
            return super.visitCompilationUnit(cu, ctx);
        }

        @Override
        public J.ClassDeclaration visitClassDeclaration(J.ClassDeclaration c, ExecutionContext ctx) {
            String fqn = classFqn(c);
            classStack.push(fqn);
            int line = lineOf(c);

            String kind = c.getKind() == J.ClassDeclaration.Kind.Type.Interface ? "interface" : "class";
            acc.nodes.add(new Node(fqn, currentFile, line, c.getSimpleName(), annotationNames(c.getLeadingAnnotations()), kind));

            // extends
            if (c.getExtends() != null) {
                JavaType.FullyQualified parent = TypeUtils.asFullyQualified(c.getExtends().getType());
                if (parent != null) {
                    acc.edges.add(new Edge(fqn, parent.getFullyQualifiedName(), lineOf(c.getExtends()), "extends"));
                }
            }
            // implements
            if (c.getImplements() != null) {
                for (org.openrewrite.java.tree.TypeTree iface : c.getImplements()) {
                    JavaType.FullyQualified ifq = TypeUtils.asFullyQualified(iface.getType());
                    if (ifq != null) {
                        acc.edges.add(new Edge(fqn, ifq.getFullyQualifiedName(), lineOf(iface), "implements"));
                    }
                }
            }
            try {
                return super.visitClassDeclaration(c, ctx);
            } finally {
                classStack.pop();
            }
        }

        @Override
        public J.MethodDeclaration visitMethodDeclaration(J.MethodDeclaration m, ExecutionContext ctx) {
            String owner = classStack.isEmpty() ? "<top>" : classStack.peek();
            String mFqn = owner + "." + m.getSimpleName() + signature(m);
            methodStack.push(mFqn);
            int line = lineOf(m);
            acc.nodes.add(new Node(mFqn, currentFile, line, m.getSimpleName() + signature(m),
                    annotationNames(m.getLeadingAnnotations()), "method"));
            try {
                return super.visitMethodDeclaration(m, ctx);
            } finally {
                methodStack.pop();
            }
        }

        @Override
        public J.MethodInvocation visitMethodInvocation(J.MethodInvocation mi, ExecutionContext ctx) {
            String caller = methodStack.isEmpty() ? "<top>" : methodStack.peek();
            JavaType.Method mt = mi.getMethodType();
            if (mt != null) {
                JavaType.FullyQualified declaring = mt.getDeclaringType();
                String calleeFqn = (declaring == null ? "?" : declaring.getFullyQualifiedName())
                        + "." + mt.getName() + signature(mt);
                acc.edges.add(new Edge(caller, calleeFqn, lineOf(mi), "invoke"));
            } else {
                acc.edges.add(new Edge(caller, "?." + mi.getSimpleName() + "(?)", lineOf(mi), "invoke"));
            }
            return super.visitMethodInvocation(mi, ctx);
        }

        // ---- helpers ----

        private String relPath(Path source) {
            try {
                return repoRoot.relativize(repoRoot.resolve(source)).toString().replace('\\', '/');
            } catch (Exception e) {
                return source.toString().replace('\\', '/');
            }
        }

        private static int lineOf(J node) {
            if (node == null) return -1;
            try {
                return node.getMarkers().findFirst(org.openrewrite.marker.Range.class)
                        .map(r -> r.getStart().getLine()).orElse(-1);
            } catch (Throwable t) {
                return -1;
            }
        }

        private static String classFqn(J.ClassDeclaration c) {
            JavaType.FullyQualified t = c.getType();
            return t == null ? "?." + c.getSimpleName() : t.getFullyQualifiedName();
        }

        private static String signature(J.MethodDeclaration m) {
            if (m.getMethodType() != null) return signature(m.getMethodType());
            return "(?)";
        }

        private static String signature(JavaType.Method mt) {
            String params = mt.getParameterTypes().stream()
                    .map(CgEmitVisitor::typeName)
                    .collect(Collectors.joining(","));
            return "(" + params + ")";
        }

        private static String typeName(JavaType t) {
            if (t == null) return "?";
            if (t instanceof JavaType.FullyQualified fq) return fq.getFullyQualifiedName();
            if (t instanceof JavaType.Primitive p) return p.getKeyword();
            return t.toString();
        }

        private static List<String> annotationNames(List<J.Annotation> anns) {
            if (anns == null) return List.of();
            List<String> out = new ArrayList<>(anns.size());
            for (J.Annotation a : anns) {
                JavaType.FullyQualified t = TypeUtils.asFullyQualified(a.getType());
                if (t != null) {
                    out.add(t.getFullyQualifiedName());
                } else {
                    out.add(a.getSimpleName());
                }
            }
            return out;
        }
    }
}
