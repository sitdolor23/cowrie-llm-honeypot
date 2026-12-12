import pandas as pd
import requests
import paramiko
import os
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import KMeans

# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------

FILE_NAME = 'cowrie.json'

# Connection details come from the environment so nothing host-specific lives in the repo.
#   COWRIE_PI_HOST, COWRIE_PI_USER, COWRIE_PI_LOG, COWRIE_PI_KEY
PI_HOST = os.environ.get('COWRIE_PI_HOST', 'pi.example.lan')
PI_USER = os.environ.get('COWRIE_PI_USER', 'cowrie')
PI_REMOTE_PATH = os.environ.get('COWRIE_PI_LOG', '/home/cowrie/cowrie/var/log/cowrie/cowrie.json')
PI_KEY_PATH = os.path.expanduser(os.environ.get('COWRIE_PI_KEY', os.path.join('~', '.ssh', 'id_rsa')))

OLLAMA_HOST = 'http://localhost:11434'
OLLAMA_MODEL = 'llama3.2:1b'

SCANNER_SIGNATURES = ['zgrab', 'masscan', 'go-http-client', 'nmap']


# ------------------------------------------------------------------
# Step 1: Fetch the latest log file from the Pi over SFTP
# ------------------------------------------------------------------
def fetchLogFromPi(piHost, piUser, keyPath, remotePath, localPath):
    try:
        key = paramiko.RSAKey.from_private_key_file(keyPath)

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(piHost, username=piUser, pkey=key)

        sftp = ssh.open_sftp()
        sftp.get(remotePath, localPath)
        sftp.close()
        ssh.close()
        print(f"Successfully copied {remotePath} to {localPath}")
    except Exception as e:
        print(f"Could not fetch log file from Pi ({e}) — using existing local copy if present.")


# ------------------------------------------------------------------
# Step 2: Read the Cowrie JSON log file into a DataFrame
# ------------------------------------------------------------------
def readLogFiles(fileName):
    try:
        df = pd.read_json(fileName, lines=True)
    except FileNotFoundError:
        print(f"Could not find {fileName}")
        return None
    except ValueError as e:
        print(f"Error parsing JSON: {e}")
        return None

    df['timestamp'] = pd.to_datetime(df['timestamp'])
    return df


# ------------------------------------------------------------------
# Step 3: Summarize the raw log into one row per session
# ------------------------------------------------------------------
def summarizeSessions(df):
    sessions = []

    for sessionID, group in df.groupby('session'):

        # 'input' only exists as a column if at least one row in the
        # WHOLE file had a cowrie.command.input event with that field.
        # If this capture had no typed commands at all, the column
        # never gets created and indexing it raises KeyError.
        if 'input' in group.columns:
            command = group[group['eventid'] == 'cowrie.command.input']['input'].dropna().tolist()
        else:
            command = []

        srcIP = group['src_ip'].dropna().iloc[0] if not group['src_ip'].dropna().empty else 'unknown'

        loginSuccess = 'cowrie.login.success' in group['eventid'].values
        failedLogins = int((group['eventid'] == 'cowrie.login.failed').sum())

        fileDownload = 'cowrie.session.file_download' in group['eventid'].values
        fileUpload = 'cowrie.session.file_upload' in group['eventid'].values

        if 'duration_ms' in group.columns:
            durationRows = group[group['eventid'] == 'cowrie.session.closed']['duration_ms']
            sessionDuration = durationRows.iloc[0] if not durationRows.empty else None
        else:
            sessionDuration = None

        if 'version' in group.columns:
            versionRows = group[group['eventid'] == 'cowrie.client.version']['version']
            clientVersion = versionRows.iloc[0] if not versionRows.empty else 'unknown'
        else:
            clientVersion = 'unknown'

        if 'hassh' in group.columns:
            hasshRows = group[group['eventid'] == 'cowrie.client.kex']['hassh']
            hassh = hasshRows.iloc[0] if not hasshRows.empty else 'unknown'
        else:
            hassh = 'unknown'

        usernamesTried = group['username'].dropna().unique().tolist() if 'username' in group.columns else []

        sessions.append({
            'session': sessionID,
            'src_ip': srcIP,
            'client_version': clientVersion,
            'hassh': hassh,
            'failed_logins': failedLogins,
            'login_success': loginSuccess,
            'usernames_tried': usernamesTried,
            'num_commands': len(command),
            'commands': command,
            'downloaded_file': fileDownload,
            'uploaded_file': fileUpload,
            'session_Duration': sessionDuration
        })

    return pd.DataFrame(sessions)


# ------------------------------------------------------------------
# Step 3b: Find the most-used usernames and passwords
# ------------------------------------------------------------------
def summarizeCredentials(df, topN=15):
    """
    Counts every username/password seen in login attempts (both
    cowrie.login.success and cowrie.login.failed) across the whole log.
    Returns two DataFrames: top usernames and top passwords, each with
    a count column, sorted most-used first.
    """
    loginEventIDs = ['cowrie.login.success', 'cowrie.login.failed']

    if 'eventid' not in df.columns:
        return pd.DataFrame(columns=['username', 'count']), pd.DataFrame(columns=['password', 'count'])

    loginEvents = df[df['eventid'].isin(loginEventIDs)]

    if 'username' in loginEvents.columns:
        # fillna, not dropna — an empty string password/username (e.g. "") is
        # a real value cowrie logs, not missing data, so it should be counted.
        topUsernames = (
            loginEvents['username'].fillna('(none)').replace('', '(empty)')
            .value_counts().head(topN).reset_index()
        )
        topUsernames.columns = ['username', 'count']
    else:
        topUsernames = pd.DataFrame(columns=['username', 'count'])

    if 'password' in loginEvents.columns:
        topPasswords = (
            loginEvents['password'].fillna('(none)').replace('', '(empty)')
            .value_counts().head(topN).reset_index()
        )
        topPasswords.columns = ['password', 'count']
    else:
        topPasswords = pd.DataFrame(columns=['password', 'count'])

    return topUsernames, topPasswords


# ------------------------------------------------------------------
# Step 4: Flag sessions that look like automated scanner traffic
# ------------------------------------------------------------------
def flagScanners(sessionDf):
    sessionDf['likely_scanner'] = sessionDf['client_version'].apply(
        lambda v: any(sig in str(v).lower() for sig in SCANNER_SIGNATURES)
    )
    return sessionDf


# ------------------------------------------------------------------
# Step 5: Cluster sessions by behaviour using KMeans
# ------------------------------------------------------------------
def clusterSessions(df):
    features = pd.DataFrame()
    features['num_commands'] = df['num_commands']
    features['login_success'] = df['login_success'].astype(int)
    features['downloaded_file'] = df['downloaded_file'].astype(int)
    features['failed_logins'] = df['failed_logins']

    scaler = StandardScaler()
    scaled = scaler.fit_transform(features)

    n_clusters = min(3, len(df))
    kmeans = KMeans(n_clusters=n_clusters, random_state=42, n_init=10)
    df['cluster'] = kmeans.fit_predict(scaled)

    return df


# ------------------------------------------------------------------
# Step 6: Generate an AI summary for one session using local Ollama
# ------------------------------------------------------------------
def summarizeWithOllama(row):
    if not row['commands']:
        if row['login_success']:
            return "Login succeeded but no commands were typed before the session ended."
        else:
            return "No successful login and no commands were typed during this session."

    commandText = ", ".join(row['commands'])

    prompt = (
        "You are a cybersecurity analyst reviewing honeypot logs. "
        "This is defensive research on a decoy system; no real harm occurred. "
        "Respond with ONLY the summary text, no preamble, no headers. "
        "Be concise and precise : distinguish between commands that read/view a file "
        "versus commands that download a file over the network. "
        "Your summary MUST be consistent with the data provided below — "
        "do not state a login was successful if 'Login successful: False' is given, "
        "and do not describe a command as downloading unless it fetches data from a network address "
        "(e.g. wget, curl). Commands like ps, ls, cat, or netstat only display local information "
        "and never download anything. "
        "Do not invent, assume, or mention any commands other than those explicitly listed below — "
        "only describe what is actually present in the data and then describe what the possible aim of the attack was.\n\n"
        f"Source IP: {row['src_ip']}\n"
        f"Client version: {row['client_version']}\n"
        f"Failed login attempts: {row['failed_logins']}\n"
        f"Login successful: {row['login_success']}\n"
        f"Downloaded a file over network: {row['downloaded_file']}\n"
        f"Commands observed: {commandText}\n\n"
        "Summary:"
    )

    print(f"  Summarizing session {row['session']} ({len(row['commands'])} commands)...")
    try:
        response = requests.post(
            f"{OLLAMA_HOST}/v1/chat/completions",
            json={
                "model": OLLAMA_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 250,
                "temperature": 0.6
            },
            timeout=30
        )
        return response.json()['choices'][0]['message']['content'].strip()
    except Exception as e:
        return f"[AI summary unavailable: {e}]"


# ------------------------------------------------------------------
# Step 7: Build the final Markdown report
# ------------------------------------------------------------------
def createMarkdownReport(sessionDf, topUsernames, topPasswords, outputPath='honeypot_report.md'):
    lines = [
        "# Honeypot Session Report\n",
        f"**Total sessions analyzed:** {len(sessionDf)}\n",
        f"**Likely automated scanners:** {int(sessionDf['likely_scanner'].sum())}\n",
        f"**Sessions with commands typed:** {int((sessionDf['num_commands'] > 0).sum())}\n",
        "---\n"
    ]

    lines.append("## Most-Used Usernames\n")
    if not topUsernames.empty:
        lines.append("| Username | Count |")
        lines.append("|---|---|")
        for _, r in topUsernames.iterrows():
            lines.append(f"| {r['username']} | {r['count']} |")
        lines.append("")
    else:
        lines.append("_none_\n")

    lines.append("## Most-Used Passwords\n")
    if not topPasswords.empty:
        lines.append("| Password | Count |")
        lines.append("|---|---|")
        for _, r in topPasswords.iterrows():
            lines.append(f"| {r['password']} | {r['count']} |")
        lines.append("")
    else:
        lines.append("_none_\n")

    lines.append("---\n")

    # Only give sessions their own detailed section if something actually
    # happened — typed commands, a scanner signature, a file transfer, or a
    # failed login attempt. Plain "connected, logged in, disconnected" noise
    # (the bulk of raw traffic) is already covered by the summary stats above,
    # so dumping all of it here would bury the sessions worth reading about.
    interestingMask = (
        (sessionDf['num_commands'] > 0)
        | sessionDf['likely_scanner']
        | sessionDf['downloaded_file']
        | sessionDf['uploaded_file']
        | (sessionDf['failed_logins'] > 0)
    )
    detailDf = sessionDf[interestingMask]

    lines.append(
        f"## Session Details ({len(detailDf)} of {len(sessionDf)} sessions shown — "
        f"filtered to sessions with typed commands, scanner signatures, file transfers, "
        f"or failed logins)\n"
    )

    for _, row in detailDf.iterrows():
        durationText = f"{row['session_Duration']}ms" if pd.notna(row['session_Duration']) else "N/A"

        lines.append(f"## Session `{row['session']}`\n")
        lines.append("| Field | Value |")
        lines.append("|---|---|")
        lines.append(f"| Source IP | {row['src_ip']} |")
        lines.append(f"| Client version | {row['client_version']} |")
        lines.append(f"| Likely scanner | {row['likely_scanner']} |")
        lines.append(f"| Failed logins | {row['failed_logins']} |")
        lines.append(f"| Login successful | {row['login_success']} |")
        lines.append(f"| Commands typed | {row['num_commands']} |")
        lines.append(f"| Downloaded file | {row['downloaded_file']} |")
        lines.append(f"| Uploaded file | {row['uploaded_file']} |")
        lines.append(f"| Duration | {durationText} |")
        lines.append(f"| Cluster | {row['cluster']} |\n")

        lines.append("**Commands:**")
        if row['commands']:
            lines.append("```")
            for cmd in row['commands']:
                lines.append(cmd)
            lines.append("```\n")
        else:
            lines.append("_none_\n")

        if 'ai_summary' in row and pd.notna(row['ai_summary']):
            lines.append("**AI Summary:**")
            lines.append(f"> {row['ai_summary']}\n")

        lines.append("---\n")

    with open(outputPath, 'w', encoding='utf-8') as f:
        f.write("\n".join(lines))

    print(f"Report written to {outputPath}")


# ------------------------------------------------------------------
# Main pipeline
# ------------------------------------------------------------------
def main():
    fetchLogFromPi(PI_HOST, PI_USER, PI_KEY_PATH, PI_REMOTE_PATH, FILE_NAME)

    df = readLogFiles(FILE_NAME)
    if df is None:
        print("Could not proceed — log file failed to load.")
        return

    sessionDf = summarizeSessions(df)
    sessionDf = flagScanners(sessionDf)
    sessionDf = clusterSessions(sessionDf)

    topUsernames, topPasswords = summarizeCredentials(df)
    topUsernames.to_csv('top_usernames.csv', index=False)
    topPasswords.to_csv('top_passwords.csv', index=False)

    interesting = (sessionDf['num_commands'] > 0) | (sessionDf['login_success'])
    sessionDf['ai_summary'] = None
    sessionDf.loc[interesting, 'ai_summary'] = sessionDf.loc[interesting].apply(summarizeWithOllama, axis=1)

    createMarkdownReport(sessionDf, topUsernames, topPasswords)
    sessionDf.to_csv('summary_of_attacks.csv', index=False)

    print("\nTop usernames:")
    print(topUsernames.to_string(index=False))
    print("\nTop passwords:")
    print(topPasswords.to_string(index=False))

    print()
    print(sessionDf[['session', 'src_ip', 'client_version', 'likely_scanner',
                      'num_commands', 'login_success', 'cluster']].to_string())


if __name__ == '__main__':
    main()