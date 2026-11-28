/* Offline actual-owner bridge for the Python host; never uses system PC/SC. */
package org.satochip.applet;

import java.io.*;
import java.lang.reflect.*;
import java.security.Security;
import java.util.*;
import javacard.framework.AID;
import javax.smartcardio.*;
import pro.javacard.engine.JavaCardEngine;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class LifecycleBridge {
    static Field field(Class<?> type,String name)throws Exception{for(Class<?> c=type;c!=null;c=c.getSuperclass())try{Field f=c.getDeclaredField(name);f.setAccessible(true);return f;}catch(NoSuchFieldException ignored){}throw new NoSuchFieldException(name);}
    public static void main(String[] args)throws Exception{
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel","off");Security.addProvider(new BouncyCastleProvider());
        byte[] aidBytes=HexFormat.of().parseHex("f05641554c54584d01"),installation=new byte[32];Arrays.fill(installation,(byte)0x42);
        JavaCardEngine engine=JavaCardEngine.create();AID aid=new AID(aidBytes,(short)0,(byte)aidBytes.length);
        engine.installApplet(aid,XmrApplet.class,installation);
        Object registry=field(engine.getClass(),"globalPlatform").get(engine),entry=registry.getClass().getMethod("lookup",AID.class).invoke(registry,aid);
        Object applet=field(entry.getClass(),"instance").get(entry),publicKey=field(applet.getClass(),"authPublic").get(applet);
        byte[] publicPoint=new byte[65];publicKey.getClass().getMethod("getW",byte[].class,short.class).invoke(publicKey,publicPoint,(short)0);
        publicPoint[0]=(byte)(2|(publicPoint[64]&1));String identity=HexFormat.of().formatHex(Arrays.copyOf(publicPoint,33));
        Card physical=null;BufferedReader input=new BufferedReader(new InputStreamReader(System.in));String line;
        try{
            while((line=input.readLine())!=null){
                try{
                    if(line.equals("IDENTITY")){System.out.println(identity);}
                    else if(line.equals("CONNECT")){
                        if(physical!=null)throw new IllegalArgumentException();
                        physical=engine.toTerminalFactory().terminals().list().get(0).connect("*");System.out.println("OK");
                    }else if(line.equals("DISCONNECT")){
                        if(physical!=null)physical.disconnect(true);physical=null;System.out.println("OK");
                    }else if(line.startsWith("APDU ")&&line.length()<=1040&&physical!=null){
                        byte[] command=HexFormat.of().parseHex(line.substring(5));
                        System.out.println(HexFormat.of().formatHex(physical.getBasicChannel().transmit(new CommandAPDU(command)).getBytes()));
                    }else throw new IllegalArgumentException();
                }catch(Exception error){System.out.println("ERROR");}
                System.out.flush();
            }
        }finally{if(physical!=null)physical.disconnect(true);}
    }
}
