import importlib.util
import json
import sys
import unittest
from unittest.mock import AsyncMock
s=importlib.util.spec_from_file_location('project_agent_tool','/opt/si-ia/kb/si_executer_outil.py')
m=importlib.util.module_from_spec(s);sys.modules[s.name]=m;s.loader.exec_module(m)

class ProjectAgent(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tool=m.Tools();self.tool.orchestrer=AsyncMock(return_value=json.dumps({'id':'plan-'+'a'*24,'statut':'en_cours'}));self.admin={'id':'owner','role':'admin'}

    async def test_no_cloud_transfer_by_default(self):
        result=json.loads(await self.tool.developper_projet('Développer une application',__user__=self.admin))
        self.assertEqual(result['statut'],'autorisation_requise');self.tool.orchestrer.assert_not_awaited()

    async def test_non_admin_cannot_launch_backend(self):
        result=json.loads(await self.tool.developper_projet('Développer une application',diffusion='cloud-ok',__user__={'id':'user','role':'user'}))
        self.assertEqual(result['statut'],'refus');self.tool.orchestrer.assert_not_awaited()

    async def test_delegate_preserves_request_and_stays_nonroot(self):
        meta={'chat_id':'chat','message_id':'message'}
        result=json.loads(await self.tool.developper_projet('Projet public : utiliser unittest, aucune installation.',diffusion='cloud-ok',__user__=self.admin,__metadata__=meta))
        args=self.tool.orchestrer.call_args.kwargs;step=args['etapes'][0]   # liste native depuis le socle du 31/10
        self.assertEqual(args['mode'],'travail');self.assertEqual(args['__metadata__'],meta)
        self.assertEqual(step['type'],'codex-dev');self.assertIn('aucune installation',step['prompt'])
        self.assertTrue(result['id'].startswith('plan-'));self.assertIn('même plan',result['suite'])

    async def test_explicit_acceptance_command_is_forwarded(self):
        argv=['/usr/bin/python3','-m','unittest','discover','-v']
        # liste native (schéma du 31/10) puis chaîne JSON (appels de l'ancien schéma encore dans l'historique)
        for valeur in (argv, json.dumps(argv)):
            await self.tool.developper_projet('Développer un projet public',diffusion='cloud-ok',verification_argv=valeur,fichiers_attendus='projet.zip, README.md',__user__=self.admin)
            step=self.tool.orchestrer.call_args.kwargs['etapes'][0]
            self.assertEqual(step['verification_argv'],argv);self.assertEqual(step['fichiers_attendus'],['projet.zip','README.md'])

if __name__=='__main__':unittest.main()
