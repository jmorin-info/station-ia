"""Identifier-only lookup must not wait on a nested model generation."""
import ast
import json
from pathlib import Path
import re
import types
import unittest

from _charge_recherche import SI_MCP, charger

class ExactQueries(unittest.TestCase):
    def test_exact_hits_avoid_embedding_and_keep_diffusion_filters(self):
        requests=[]
        points=[{'payload':{'rel':'inventory.md','text':'198.18.10.250'}}]
        def qdrant(method,path,payload):
            requests.append(payload)
            return {'points':points}
        def forbidden(*args,**kwargs): raise AssertionError('Embedding must not be needed for exact hits')
        scope=charger(qdrant=qdrant,embed=forbidden,DIFFUSIONS=['local','cloud-ok'])
        scope['_reformulations']=forbidden
        details={}
        result=scope['_recherche']('198.18.10.250',1,source='docs',site='site-a',details=details)
        self.assertEqual(result[0]['rel'],'inventory.md')
        must=requests[0]['filter']['must']
        self.assertEqual(must[0]['match']['any'],['local','cloud-ok'])
        # 31/10 : filtre de site tolérant (alias, documents transverses sans site inclus)
        self.assertIn({'should':[{'key':'site','match':{'value':'site-a'}},{'key':'site','match':{'value':''}}]},must)
        self.assertEqual(details['classement'],'exact')
        points.clear()
        # aucun résultat sous filtre : nouvel essai sans filtre, qui reste exact (jamais de voisin sémantique)
        self.assertEqual(scope['_recherche']('198.18.10.250',1,source='inventaire',details=details),[])
        self.assertTrue(details['filtres_relaches'])
        self.assertEqual(details['candidats'],0)

    def load_function(self, chat):
        source=ast.parse(SI_MCP.read_text())
        selected=[node for node in source.body if
                  isinstance(node,ast.FunctionDef) and node.name=='_reformulations' or
                  isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='EXACT' for t in node.targets)]
        scope={'re':re,'json':json,'chat':chat,'httpx':types.SimpleNamespace(HTTPError=RuntimeError)}
        exec(compile(ast.Module(body=selected,type_ignores=[]),'<active-source>','exec'),scope)
        return scope['_reformulations']

    def test_exact_ip_and_host_never_call_model(self):
        def forbidden(*args,**kwargs): raise AssertionError('Unexpected nested generation')
        function=self.load_function(forbidden)
        for query in ('198.18.10.250','203.0.113.0/24','DC01',' DC01.entreprise.example '):
            with self.subTest(query=query): self.assertEqual(function(query),[])

    def test_natural_language_keeps_reformulation(self):
        calls=[]
        def chat(*args,**kwargs):
            calls.append(1)
            return json.dumps({'reformulations':['audit des sauvegardes']})
        self.assertEqual(self.load_function(chat)('historique de sauvegarde'),['audit des sauvegardes'])
        self.assertEqual(len(calls),1)

if __name__=='__main__': unittest.main()
