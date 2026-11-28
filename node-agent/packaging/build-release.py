#!/usr/bin/env python3
"""Build a checksum-pinned offline release; never publishes or deploys it."""
import argparse,json,pathlib,subprocess,tarfile
p=argparse.ArgumentParser();p.add_argument('--output',required=True,type=pathlib.Path);a=p.parse_args()
root=pathlib.Path(__file__).resolve().parents[2];out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip();dirty=bool(subprocess.check_output(['git','status','--porcelain'],cwd=root,text=True).strip())
for arch in ['amd64','arm64']:
 env=__import__('os').environ.copy();env.update(CGO_ENABLED='0',GOOS='linux',GOARCH=arch)
 subprocess.run(['go','build','-trimpath','-buildvcs=false','-o',str(out/('flux-agent-linux-'+arch)),'./cmd/flux-agent'],cwd=root/'node-agent',env=env,check=True)
for arch in ['amd64','arm64']:
 env=__import__('os').environ.copy();env.update(CGO_ENABLED='0',GOOS='linux',GOARCH=arch,GOTOOLCHAIN='go1.25.4')
 subprocess.run(['go','build','-trimpath','-buildvcs=false','-o',str(out/('gost-managed-linux-'+arch)),'.'],cwd=root/'go-gost',env=env,check=True)
args=['python3',str(root/'node-agent/packaging/finalize-release.py'),'--directory',str(out),'--source',commit]
if dirty:args+=['--dirty']
subprocess.run(args,check=True)
pin=(out/'MANIFEST.sha256').read_text().strip()
archive=out.parent/(out.name+'.tar.gz')
with tarfile.open(archive,'w:gz') as t:t.add(out,arcname=out.name)
print(json.dumps({'directory':str(out),'archive':str(archive),'manifestSha256':pin,'published':False}))
