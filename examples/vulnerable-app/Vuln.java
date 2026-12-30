// DO NOT DEPLOY — Intentionally vulnerable Java test fixture
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ObjectInputStream;

public class Vuln {
  public void run(String cmd, String expr, String id, java.io.InputStream in) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    ObjectInputStream ois = new ObjectInputStream(in);
    Runtime.getRuntime().exec(cmd);
    parser.parseExpression(expr);
    String q = "SELECT * FROM accounts WHERE id = " + id;
    java.security.MessageDigest.getInstance("MD5");
  }
}
