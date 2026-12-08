import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ScannerGUI extends JFrame {

    private final JTextField pathField;
    private final JButton selectButton;
    private final JTable resultsTable;
    private final DefaultTableModel tableModel;
    private final JLabel statusLabel;
    private final JProgressBar progressBar;
    private final Set<String> clonedHashes = new HashSet<>();

    public ScannerGUI() {
        setTitle("Local Hash & Malware Signature Analyzer");
        setSize(950, 550);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        setLayout(new BorderLayout(10, 10));

        // 1. Top Panel: Folder selection
        JPanel topPanel = new JPanel(new BorderLayout(8, 8));
        topPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 0, 10));

        pathField = new JTextField("Select a directory to scan...");
        pathField.setEditable(false);
        selectButton = new JButton("Select Folder & Scan");

        topPanel.add(new JLabel("Target Directory:"), BorderLayout.WEST);
        topPanel.add(pathField, BorderLayout.CENTER);
        topPanel.add(selectButton, BorderLayout.EAST);
        add(topPanel, BorderLayout.NORTH);

        // 2. Center Panel: Results Table
        String[] columns = {"File Name", "Size (Bytes)", "Signature Status", "SHA-256", "MD5"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        resultsTable = new JTable(tableModel);
        resultsTable.setRowHeight(24);
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(180);
        resultsTable.getColumnModel().getColumn(1).setPreferredWidth(90);
        resultsTable.getColumnModel().getColumn(2).setPreferredWidth(130);
        resultsTable.getColumnModel().getColumn(3).setPreferredWidth(280);
        resultsTable.getColumnModel().getColumn(4).setPreferredWidth(180);

        // Highlight spoofed or cloned rows
        resultsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                                                           boolean isSelected, boolean hasFocus, int row, int column) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                String status = (String) table.getValueAt(row, 2);
                String sha256 = (String) table.getValueAt(row, 3);

                if (!isSelected) {
                    if (status != null && status.contains("SPOOFED")) {
                        c.setBackground(new Color(255, 204, 204)); // Light red
                        c.setForeground(Color.BLACK);
                    } else if (clonedHashes.contains(sha256)) {
                        c.setBackground(new Color(255, 235, 180)); // Light orange
                        c.setForeground(Color.BLACK);
                    } else {
                        c.setBackground(Color.WHITE);
                        c.setForeground(Color.BLACK);
                    }
                }
                return c;
            }
        });

        JScrollPane scrollPane = new JScrollPane(resultsTable);
        scrollPane.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 10));
        add(scrollPane, BorderLayout.CENTER);

        // 3. Bottom Panel: Status Bar + Progress Bar
        JPanel bottomPanel = new JPanel(new BorderLayout(10, 0));
        bottomPanel.setBorder(BorderFactory.createEmptyBorder(5, 10, 10, 10));

        statusLabel = new JLabel("Ready.");
        progressBar = new JProgressBar();
        progressBar.setPreferredSize(new Dimension(200, 18));
        progressBar.setVisible(false);

        bottomPanel.add(statusLabel, BorderLayout.CENTER);
        bottomPanel.add(progressBar, BorderLayout.EAST);
        add(bottomPanel, BorderLayout.SOUTH);

        selectButton.addActionListener(e -> chooseAndScanFolder());
    }

    private void chooseAndScanFolder() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle("Select Directory to Analyze");

        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File selectedDir = chooser.getSelectedFile();
            pathField.setText(selectedDir.getAbsolutePath());
            runBackgroundScan(selectedDir.toPath());
        }
    }

    private void runBackgroundScan(Path targetDir) {
        selectButton.setEnabled(false);
        tableModel.setRowCount(0);
        clonedHashes.clear();
        statusLabel.setText("Scanning directory...");
        progressBar.setVisible(true);
        progressBar.setIndeterminate(true);

        // Second generic parameter is AnalysisReport to stream live results
        SwingWorker<List<AnalysisReport>, AnalysisReport> worker = new SwingWorker<>() {
            @Override
            protected List<AnalysisReport> doInBackground() throws Exception {
                // Pass a lambda that calls publish() every time a file is analyzed
                return DirectoryScanner.scanDirectory(targetDir, report -> publish(report));
            }

            @Override
            protected void process(List<AnalysisReport> chunks) {
                // Runs on the UI thread: add rows immediately as they arrive
                for (AnalysisReport r : chunks) {
                    String statusText = r.isValidType() ? "OK" : "SPOOFED!";
                    tableModel.addRow(new Object[]{
                        r.filePath().getFileName().toString(),
                        r.fileSizeBytes(),
                        statusText,
                        r.sha256(),
                        r.md5()
                    });
                }
                statusLabel.setText("Scanning... (" + tableModel.getRowCount() + " files processed)");
            }

            @Override
            protected void done() {
                try {
                    List<AnalysisReport> reports = get();
                    Map<String, List<AnalysisReport>> clones = DirectoryScanner.findClones(reports);
                    clonedHashes.addAll(clones.keySet());

                    int spoofedCount = 0;
                    // Update existing rows to flag duplicates now that the full scan is complete
                    for (int i = 0; i < reports.size(); i++) {
                        AnalysisReport r = reports.get(i);
                        if (!r.isValidType()) {
                            spoofedCount++;
                        }
                        if (clonedHashes.contains(r.sha256())) {
                            String currentStatus = (String) tableModel.getValueAt(i, 2);
                            tableModel.setValueAt(currentStatus + " (CLONE)", i, 2);
                        }
                    }

                    resultsTable.repaint();
                    statusLabel.setText(String.format(
                        "Scan complete: %d files analyzed | %d spoofed signatures | %d duplicate groups.",
                        reports.size(), spoofedCount, clones.size()
                    ));
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(ScannerGUI.this,
                        "Error during scan: " + ex.getMessage(),
                        "Scan Error", JOptionPane.ERROR_MESSAGE);
                    statusLabel.setText("Scan failed.");
                } finally {
                    progressBar.setIndeterminate(false);
                    progressBar.setVisible(false);
                    selectButton.setEnabled(true);
                }
            }
        };

        worker.execute();
    }

    public static void main(String[] args) {
        System.setProperty("sun.java2d.uiScale", "2");
        SwingUtilities.invokeLater(() -> {
            ScannerGUI gui = new ScannerGUI();
            gui.setVisible(true);
        });
    }
}