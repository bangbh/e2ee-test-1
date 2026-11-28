package org.safemeet.benchmark;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.BatteryManager;
import android.content.IntentFilter;
import android.os.PowerManager;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private static native String runNativeBench(int iterations, String outputDirectory);
    private static final int CSV_REQUEST = 200;
    private static final int JSON_REQUEST = 201;
    private static final boolean NATIVE_READY;
    private static final String NATIVE_ERROR;
    static {
        boolean ready = false;
        String error = "";
        try { System.loadLibrary("safemeet_bench"); ready = true; }
        catch (Throwable e) { error = e.toString(); }
        NATIVE_READY = ready; NATIVE_ERROR = error;
    }

    private TextView output;
    private Button runButton, csvButton, jsonButton;
    private Spinner iterationSpinner;
    private String currentCsvPath, currentJsonPath;
    private JSONObject preRunEnvironment;

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int margin = dp(18);
        root.setPadding(margin, margin, margin, margin);
        scroll.addView(root);
        setContentView(scroll);
        TextView title = text("SafeMeet ARM64 Benchmark", 22, true);
        root.addView(title);
        root.addView(text("Real SafeMeet v16 Rust cryptography and PQ-floor policy", 14, false));
        root.addView(text("Device: " + Build.MANUFACTURER + " " + Build.MODEL
                + " | ABI: " + String.join(", ", Build.SUPPORTED_ABIS)
                + " | Android " + Build.VERSION.RELEASE, 13, false));
        root.addView(text("Measurements are performed locally. No network or storage permission is needed.", 13, false));
        root.addView(text("Iterations", 15, true));
        iterationSpinner = new Spinner(this);
        String[] sizes = new String[]{"100", "300", "1000"};
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,sizes);
        iterationSpinner.setAdapter(adapter);
        iterationSpinner.setSelection(1);
        root.addView(iterationSpinner);
        runButton = new Button(this);
        runButton.setText("RUN BENCHMARK");
        root.addView(runButton);
        runButton.setOnClickListener(v -> beginBenchmark());
        csvButton = new Button(this);
        csvButton.setText("EXPORT CSV");
        csvButton.setEnabled(false);
        csvButton.setOnClickListener(v -> export(CSV_REQUEST));
        root.addView(csvButton);
        jsonButton = new Button(this);
        jsonButton.setText("EXPORT JSON");
        jsonButton.setEnabled(false);
        jsonButton.setOnClickListener(v -> export(JSON_REQUEST));
        root.addView(jsonButton);
        output = text("Ready. Tap RUN BENCHMARK. Keep the screen on during the run.", 14, false);
        output.setTextIsSelectable(true);
        root.addView(output);
        if (!NATIVE_READY) {
            runButton.setEnabled(false);
            output.setText("Native library unavailable: " + NATIVE_ERROR
                + "\nAPK must include lib/arm64-v8a/libsafemeet_bench.so");
        } else if (!"arm64-v8a".equals(Build.SUPPORTED_ABIS[0])) {
            runButton.setEnabled(false);
            output.setText("This APK benchmarks native ARM64 only. Device ABI is not arm64-v8a.");
        }
    }
    private int dp(int value) {return (int)(value*getResources().getDisplayMetrics().density+0.5f);}
    private TextView text(String value,int sp,boolean bold) {
        TextView t = new TextView(this);
        t.setText(value); t.setTextSize(sp);
        t.setPadding(0,dp(8),0,dp(8));
        if (bold) t.setTypeface(null,android.graphics.Typeface.BOLD);
        return t;
    }
    private JSONObject environmentInfo() {
        JSONObject info = new JSONObject();
        try {
            Intent b = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (b != null) {
                int level=b.getIntExtra(BatteryManager.EXTRA_LEVEL,-1);
                int scale=b.getIntExtra(BatteryManager.EXTRA_SCALE,-1);
                int temperature=b.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,-1);
                if(level>=0 && scale>0) info.put("battery_percent",100.0*level/scale);
                if(temperature>=0) info.put("battery_temperature_c",temperature/10.0);
                info.put("plugged_code",b.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1));
            }
            PowerManager pm=(PowerManager)getSystemService(POWER_SERVICE);
            if(pm!=null)info.put("power_save_mode",pm.isPowerSaveMode());
        }catch(Exception ignored){}
        return info;
    }
    private void beginBenchmark() {
        preRunEnvironment=environmentInfo();
        int n = Integer.parseInt(iterationSpinner.getSelectedItem().toString());
        runButton.setEnabled(false);
        csvButton.setEnabled(false);jsonButton.setEnabled(false);
        currentCsvPath=null;currentJsonPath=null;
        output.setText("Running " + n + " iterations per operation. This may consume CPU and warm up the device.\n");
        new Thread(() -> {
            String response;
            try { response = runNativeBench(n,getFilesDir().getAbsolutePath()); }
            catch (Throwable error) { response="{\"status\":\"error\",\"message\":\"Native library failure. Check Android logs.\"}"; }
            final String json=response;
            runOnUiThread(() -> displayResult(json));
        },"SafeMeet-Benchmark-Worker").start();
    }
    private void displayResult(String response) {
        runButton.setEnabled(true);
        try {
            JSONObject report=new JSONObject(response);
            if (!"ok".equals(report.optString("status"))) {
                output.setText("Benchmark failed:\n"+report.optString("message",response));
                return;
            }
            JSONObject device=new JSONObject();
            device.put("manufacturer",Build.MANUFACTURER);
            device.put("model",Build.MODEL);
            device.put("android_version",Build.VERSION.RELEASE);
            device.put("android_sdk",Build.VERSION.SDK_INT);
            device.put("abis",new org.json.JSONArray(Build.SUPPORTED_ABIS));
            report.put("device",device);
            report.put("environment_before",preRunEnvironment);
            report.put("environment_after",environmentInfo());
            currentCsvPath=new File(getFilesDir(),report.getString("csv_file")).getAbsolutePath();
            currentJsonPath=new File(getFilesDir(),report.getString("json_file")).getAbsolutePath();
            try(java.io.FileOutputStream f=new java.io.FileOutputStream(currentJsonPath)){
                f.write(report.toString(2).getBytes(StandardCharsets.UTF_8));
            }
            csvButton.setEnabled(true);jsonButton.setEnabled(true);
            StringBuilder s=new StringBuilder();
            s.append("Completed on ").append(report.getString("architecture")).append("\n");
            s.append("Attack check: UserFallback exposes classical key; StickyPq blocks it.\n\n");
            JSONObject stats=report.getJSONObject("summary");
            java.util.Iterator<String> keys=stats.keys();
            while(keys.hasNext()) {
                String key=keys.next(); JSONObject v=stats.getJSONObject(key);
                s.append(key).append("\n  median ").append(String.format(java.util.Locale.US,"%.3f",v.getDouble("median_us")))
                 .append(" µs  | p95 ").append(String.format(java.util.Locale.US,"%.3f",v.getDouble("p95_us")))
                 .append(" µs  | p99 ").append(String.format(java.util.Locale.US,"%.3f",v.getDouble("p99_us")))
                 .append(" µs (n=").append(v.getInt("n")).append(")\n\n");
            }
            s.append("\nTap EXPORT CSV / JSON. Send both files to ChatGPT for manuscript analysis.");
            output.setText(s.toString());
        } catch(Exception e) {output.setText("Could not parse native response: "+e+"\n"+response);}
    }
    private void export(int request) {
        String path=request==CSV_REQUEST?currentCsvPath:currentJsonPath;
        if(path==null)return;
        Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(request==CSV_REQUEST?"text/csv":"application/json");
        intent.putExtra(Intent.EXTRA_TITLE,new File(path).getName());
        startActivityForResult(intent,request);
    }
    @Override protected void onActivityResult(int request, int resultCode, Intent data) {
        super.onActivityResult(request,resultCode,data);
        if(resultCode!=RESULT_OK || data==null || data.getData()==null)return;
        String path=request==CSV_REQUEST?currentCsvPath:currentJsonPath;
        if(path==null)return;
        Uri uri=data.getData();
        try(InputStream in=new FileInputStream(path); OutputStream out=getContentResolver().openOutputStream(uri)) {
            if(out==null)throw new java.io.IOException("No output stream");
            byte[] buf=new byte[8192]; int c;
            while((c=in.read(buf))!=-1){out.write(buf,0,c);}
            android.widget.Toast.makeText(this,"Exported successfully",android.widget.Toast.LENGTH_LONG).show();
        } catch(Exception e) {
            android.widget.Toast.makeText(this,"Export failed: "+e.getMessage(),android.widget.Toast.LENGTH_LONG).show();
        }
    }
}
