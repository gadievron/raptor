"""Original definition-issued binary endpoints; no native/input/ACK grant.

Private original profiles authenticate issuance independently of exported DATA
catalogs. Invocation validates then calls the retained original function without
returning to a consumer for a mutable endpoint lookup.
"""
import sys
from types import FunctionType,ModuleType
from typing import TYPE_CHECKING


if TYPE_CHECKING is True:
    from types import CellType, CodeType

    _EndpointPrimitive = None | bool | str | int | float
    _EndpointProfile = tuple[
        dict[object, object] | None, str | None, FunctionType, CodeType,
        dict[object, object], tuple[_EndpointPrimitive, ...] | None,
        dict[str, _EndpointPrimitive] | None,
        tuple[tuple[str, _EndpointPrimitive], ...],
        tuple[CellType, ...] | None, tuple[object, ...], object,
    ]
    _EndpointProfiles = tuple[_EndpointProfile, ...]
    _SealedEndpoint = tuple[
        FunctionType, CodeType, dict[object, object], None, None,
        ModuleType, str, dict[object, object], dict[str, ModuleType],
        tuple[CellType, ...], tuple[int, ...],
    ]

_SYS_NAMESPACE=ModuleType.__getattribute__(sys,'__dict__')
_SYS_MODULES=sys.modules

def _profile(namespace,name,function):
    if type(function) is not FunctionType:
        raise ValueError('binary endpoint is not an original function')
    defaults=function.__defaults__
    if defaults is not None and (type(defaults) is not tuple
            or any(type(value) not in (type(None),bool,str,int,float) for value in defaults)):
        raise ValueError('binary endpoint mutable positional default unsupported')
    keywords=function.__kwdefaults__
    if keywords is not None and (type(keywords) is not dict
            or any(type(key) is not str or type(value) not in (type(None),bool,str,int,float)
                   for key,value in dict.items(keywords))):
        raise ValueError('binary endpoint mutable keyword default unsupported')
    closure=function.__closure__
    cells=tuple(cell.cell_contents for cell in closure) if closure is not None else ()
    dictionary=function.__dict__
    if type(dictionary) is not dict or not (not [_k for _k in list(dict.keys(dictionary)) if type(_k) is not str]):
        raise ValueError('binary endpoint function metadata unavailable')
    wrapped=dict.get(dictionary,'__wrapped__')
    row=(namespace,name,function,function.__code__,function.__globals__,defaults,keywords,
         tuple(dict.items(keywords)) if keywords is not None else (),closure,cells,wrapped)
    children=[]
    for value in (*cells,wrapped):
        if type(value) is FunctionType and value is not function:
            children.extend(_profile(None,None,value))
    return (row,*children)


def _original_registry_definition():
    issued={};peers={}
    original_sys=_SYS_NAMESPACE;original_modules=_SYS_MODULES
    CFunctionType=FunctionType;CModuleType=ModuleType;profile_builder=_profile
    def seal_endpoints(names):
        frame=sys._getframe(1);namespace=frame.f_globals
        name=dict.get(namespace,'__name__')
        module=dict.get(original_modules,name) if type(name) is str else None
        if (frame.f_code.co_name!='<module>' or type(module) is not CModuleType
                or CModuleType.__getattribute__(module,'__dict__') is not namespace
                or type(names) is not tuple or len(names)>256 or len(issued)>=64):
            raise ValueError('binary endpoints not original module definition')
        for key in names:
            if type(key) is not str:raise ValueError('binary endpoint name shape')
        if name in issued:raise ValueError('binary endpoint definition already enrolled')
        entries={key:profile_builder(namespace,key,dict.get(namespace,key)) for key in names}
        catalog=(module,namespace,original_sys,original_modules,entries,name)
        # This immutable original issuance witness is closure-private. Public
        # PEERS/catalog entries remain descriptive caches and cannot enroll.
        dict.__setitem__(issued,name,(catalog,tuple(dict.items(entries))))
        dict.__setitem__(peers,name,catalog)
        return catalog

    def binding_current(catalog,names):
        if type(names) is not tuple:return False
        if type(catalog) is not tuple or len(catalog)!=6:return False
        module,namespace,sys_namespace,modules,entries,module_name=catalog
        if type(module_name) is not str:return False
        receipt=dict.get(issued,module_name)
        if receipt is None or receipt[0] is not catalog:return False
        originals=receipt[1]
        if (type(module) is not CModuleType or type(namespace) is not dict
                or len(namespace)>16384 or CModuleType.__getattribute__(module,'__dict__') is not namespace
                or sys_namespace is not original_sys or modules is not original_modules
                or type(entries) is not dict or len(entries)!=len(originals)):
            return False
        for key in namespace:
            if type(key) is not str:return False
        for key in original_sys:
            if type(key) is not str:return False
        if dict.get(original_sys,'modules') is not original_modules:return False
        for key in dict.copy(original_modules):
            if type(key) is not str:return False
        if dict.get(original_modules,module_name) is not module:return False
        if dict.get(namespace,'_ORIGINAL_BINARY_ENDPOINT_BINDINGS') is not catalog:return False
        for key in peers:
            if type(key) is not str:return False
        if dict.get(peers,module_name) is not catalog:return False
        for key in entries:
            if type(key) is not str:return False
        for original_name,original_profiles in originals:
            if dict.get(entries,original_name) is not original_profiles:return False
        for name in names:
            if type(name) is not str:return False
            profiles=None
            for original_name,original_profiles in originals:
                if name==original_name:profiles=original_profiles;break
            if profiles is None:return False
            for profile in profiles:
                bound_namespace,bound_name,function,code,globals_,defaults,keywords,items,closure,cells,wrapped=profile
                if (type(function) is not CFunctionType or function.__code__ is not code
                        or function.__globals__ is not globals_ or function.__defaults__ is not defaults
                        or function.__kwdefaults__ is not keywords or function.__closure__ is not closure
                        or type(globals_) is not dict):return False
                for key in globals_:
                    if type(key) is not str:return False
                if bound_namespace is not None:
                    if type(bound_namespace) is not dict:return False
                    for key in bound_namespace:
                        if type(key) is not str:return False
                    if dict.get(bound_namespace,bound_name) is not function:return False
                if keywords is not None:
                    if type(keywords) is not dict or len(keywords)!=len(items):return False
                    for key in keywords:
                        if type(key) is not str:return False
                    for key,value in items:
                        if not dict.__contains__(keywords,key) or dict.__getitem__(keywords,key) is not value:return False
                if closure is not None:
                    if len(closure)!=len(cells):return False
                    for cell,value in zip(closure,cells):
                        if cell.cell_contents is not value:return False
                dictionary=function.__dict__
                if type(dictionary) is not dict:return False
                for key in dictionary:
                    if type(key) is not str:return False
                if dict.get(dictionary,'__wrapped__') is not wrapped:return False
        return True

    def get_original_endpoint(module_name,name):
        if type(module_name) is not str or type(name) is not str:
            raise ValueError('original_binary_endpoint_invocation_shape')
        receipt=dict.get(issued,module_name)
        if receipt is None:raise ValueError('original_binary_endpoint_not_original_definition')
        catalog=receipt[0];names=(name,)
        selected=None
        for original_name,original_profiles in receipt[1]:
            if original_name==name:selected=original_profiles;break
        if selected is None:raise ValueError('original_binary_endpoint_not_enrolled')
        if type(catalog) is not tuple or len(catalog)!=6:raise ValueError('original_binary_endpoint_definition_changed')
        module,namespace,sys_namespace,modules,entries,module_name=catalog
        if type(module_name) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        receipt=dict.get(issued,module_name)
        if receipt is None or receipt[0] is not catalog:raise ValueError('original_binary_endpoint_definition_changed')
        originals=receipt[1]
        if (type(module) is not CModuleType or type(namespace) is not dict
                or len(namespace)>16384 or CModuleType.__getattribute__(module,'__dict__') is not namespace
                or sys_namespace is not original_sys or modules is not original_modules
                or type(entries) is not dict or len(entries)!=len(originals)):
            raise ValueError('original_binary_endpoint_definition_changed')
        for key in namespace:
            if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        for key in original_sys:
            if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        if dict.get(original_sys,'modules') is not original_modules:raise ValueError('original_binary_endpoint_definition_changed')
        for key in dict.copy(original_modules):
            if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        if dict.get(original_modules,module_name) is not module:raise ValueError('original_binary_endpoint_definition_changed')
        if dict.get(namespace,'_ORIGINAL_BINARY_ENDPOINT_BINDINGS') is not catalog:raise ValueError('original_binary_endpoint_definition_changed')
        for key in peers:
            if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        if dict.get(peers,module_name) is not catalog:raise ValueError('original_binary_endpoint_definition_changed')
        for key in entries:
            if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
        for original_name,original_profiles in originals:
            if dict.get(entries,original_name) is not original_profiles:raise ValueError('original_binary_endpoint_definition_changed')
        for name in names:
            if type(name) is not str:raise ValueError('original_binary_endpoint_definition_changed')
            profiles=None
            for original_name,original_profiles in originals:
                if name==original_name:profiles=original_profiles;break
            if profiles is None:raise ValueError('original_binary_endpoint_definition_changed')
            for profile in profiles:
                bound_namespace,bound_name,function,code,globals_,defaults,keywords,items,closure,cells,wrapped=profile
                if (type(function) is not CFunctionType or function.__code__ is not code
                        or function.__globals__ is not globals_ or function.__defaults__ is not defaults
                        or function.__kwdefaults__ is not keywords or function.__closure__ is not closure
                        or type(globals_) is not dict):raise ValueError('original_binary_endpoint_definition_changed')
                for key in globals_:
                    if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
                if bound_namespace is not None:
                    if type(bound_namespace) is not dict:raise ValueError('original_binary_endpoint_definition_changed')
                    for key in bound_namespace:
                        if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
                    if dict.get(bound_namespace,bound_name) is not function:raise ValueError('original_binary_endpoint_definition_changed')
                if keywords is not None:
                    if type(keywords) is not dict or len(keywords)!=len(items):raise ValueError('original_binary_endpoint_definition_changed')
                    for key in keywords:
                        if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
                    for key,value in items:
                        if not dict.__contains__(keywords,key) or dict.__getitem__(keywords,key) is not value:raise ValueError('original_binary_endpoint_definition_changed')
                if closure is not None:
                    if len(closure)!=len(cells):raise ValueError('original_binary_endpoint_definition_changed')
                    for cell,value in zip(closure,cells):
                        if cell.cell_contents is not value:raise ValueError('original_binary_endpoint_definition_changed')
                dictionary=function.__dict__
                if type(dictionary) is not dict:raise ValueError('original_binary_endpoint_definition_changed')
                for key in dictionary:
                    if type(key) is not str:raise ValueError('original_binary_endpoint_definition_changed')
                if dict.get(dictionary,'__wrapped__') is not wrapped:raise ValueError('original_binary_endpoint_definition_changed')
        return selected
    return peers,seal_endpoints,binding_current,get_original_endpoint

PEERS,seal_endpoints,binding_current,get_original_endpoint=_original_registry_definition()
del _original_registry_definition
SEALED_CHECKER=(binding_current,binding_current.__code__,binding_current.__globals__,
    binding_current.__defaults__,binding_current.__kwdefaults__,
    _SYS_MODULES[__name__],__name__,_SYS_NAMESPACE,_SYS_MODULES,
    binding_current.__closure__,tuple(id(cell.cell_contents) for cell in binding_current.__closure__))  # type: _SealedEndpoint
SEALED_ACCESSOR=(get_original_endpoint,get_original_endpoint.__code__,get_original_endpoint.__globals__,
    get_original_endpoint.__defaults__,get_original_endpoint.__kwdefaults__,
    _SYS_MODULES[__name__],__name__,_SYS_NAMESPACE,_SYS_MODULES,
    get_original_endpoint.__closure__,tuple(id(cell.cell_contents) for cell in get_original_endpoint.__closure__))  # type: _SealedEndpoint
